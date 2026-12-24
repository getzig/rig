//! Supply-chain auditing (standard OSV 1.x advisories, yanked releases, SPDX license expressions)
//! and full-DAG SBOM generation (SPDX 2.3 JSON & CycloneDX 1.5 JSON).

const std = @import("std");
const Allocator = std.mem.Allocator;
const lock_mod = @import("lock.zig");
const semver = @import("semver.zig");

pub const Advisory = struct {
    id: []const u8,
    package: []const u8,
    affected_range: []const u8,
    severity: []const u8 = "HIGH",
    summary: []const u8 = "",
};

pub const ParsedAdvisories = struct {
    items: []const Advisory,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *ParsedAdvisories, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const AuditFinding = struct {
    kind: Kind,
    package_name: []const u8,
    version: []const u8,
    detail: []const u8,

    pub const Kind = enum {
        vulnerability,
        yanked,
        disallowed_license,
        invalid_advisory,
    };
};

pub const AuditOptions = struct {
    advisories: []const Advisory = &.{},
    /// Empty allowlist disables license policy checks.
    allowed_licenses: []const []const u8 = &.{},
};

pub const AuditReport = struct {
    findings: []const AuditFinding,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *AuditReport, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const SbomFormat = enum {
    spdx,
    cyclonedx,
};

/// Parses either standard OSV 1.x JSON (single object, array, or `{"vulns":[...]}`)
/// or rig's legacy flat advisory array `[{"id","package","affected_range","severity","summary"}]`.
pub fn parseAdvisoriesJson(gpa: Allocator, json_bytes: []const u8) !ParsedAdvisories {
    var parsed = try std.json.parseFromSlice(std.json.Value, gpa, json_bytes, .{});
    defer parsed.deinit();

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var out: std.ArrayList(Advisory) = .empty;

    switch (parsed.value) {
        .array => |arr| {
            for (arr.items) |item| try extractAdvisoriesFromValue(arena, item, &out);
        },
        .object => |obj| {
            if (obj.get("vulns")) |vulns| {
                if (vulns != .array) return error.InvalidAdvisoryJson;
                for (vulns.array.items) |item| try extractAdvisoriesFromValue(arena, item, &out);
            } else {
                try extractAdvisoriesFromValue(arena, parsed.value, &out);
            }
        },
        else => return error.InvalidAdvisoryJson,
    }

    return .{
        .items = try out.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

fn extractAdvisoriesFromValue(arena: Allocator, val: std.json.Value, out: *std.ArrayList(Advisory)) !void {
    if (val != .object) return error.InvalidAdvisoryJson;
    const obj = val.object;
    const id = getJsonString(obj, "id") orelse return error.InvalidAdvisoryJson;
    const summary = getJsonString(obj, "summary") orelse "";

    // Legacy flat format: `{ "id", "package", "affected_range", ... }`.
    if (getJsonString(obj, "package")) |pkg| {
        const range = getJsonString(obj, "affected_range") orelse return error.InvalidAdvisoryJson;
        const sev = getJsonString(obj, "severity") orelse "HIGH";
        try out.append(arena, .{
            .id = try arena.dupe(u8, id),
            .package = try arena.dupe(u8, pkg),
            .affected_range = try arena.dupe(u8, range),
            .severity = try arena.dupe(u8, sev),
            .summary = try arena.dupe(u8, summary),
        });
        return;
    }

    // Standard OSV 1.x schema.
    const sev = extractOsvSeverity(obj);
    const affected_val = obj.get("affected") orelse return;
    if (affected_val != .array) return error.InvalidAdvisoryJson;

    for (affected_val.array.items) |aff| {
        if (aff != .object) continue;
        const pkg_obj = aff.object.get("package") orelse continue;
        if (pkg_obj != .object) continue;
        // Skip advisories explicitly scoped to unrelated ecosystems (e.g. npm, PyPI); accept omitted or "Zig".
        if (getJsonString(pkg_obj.object, "ecosystem")) |eco| {
            if (eco.len > 0 and !std.ascii.eqlIgnoreCase(eco, "Zig")) continue;
        }
        const pkg_name = getJsonString(pkg_obj.object, "name") orelse continue;

        var added_from_ranges = false;
        if (aff.object.get("ranges")) |ranges_val| {
            if (ranges_val == .array) {
                for (ranges_val.array.items) |r| {
                    if (r != .object) continue;
                    // Skip `GIT` commit-SHA ranges; only SemVer/ecosystem version ranges are comparable.
                    if (getJsonString(r.object, "type")) |rtype| {
                        if (!std.ascii.eqlIgnoreCase(rtype, "SEMVER") and !std.ascii.eqlIgnoreCase(rtype, "ECOSYSTEM")) {
                            continue;
                        }
                    }
                    const events_val = r.object.get("events") orelse continue;
                    if (events_val != .array) continue;
                    if (try osvEventsToRange(arena, events_val.array.items)) |range_str| {
                        try out.append(arena, .{
                            .id = try arena.dupe(u8, id),
                            .package = try arena.dupe(u8, pkg_name),
                            .affected_range = range_str,
                            .severity = try arena.dupe(u8, sev),
                            .summary = try arena.dupe(u8, summary),
                        });
                        added_from_ranges = true;
                    }
                }
            }
        }

        // Only expand enumerated `versions` if no SemVer range already captured this affected entry.
        if (!added_from_ranges) {
            if (aff.object.get("versions")) |vers_val| {
                if (vers_val == .array) {
                    for (vers_val.array.items) |v| {
                        if (v != .string) continue;
                        try out.append(arena, .{
                            .id = try arena.dupe(u8, id),
                            .package = try arena.dupe(u8, pkg_name),
                            .affected_range = try arena.print("={s}", .{v.string}),
                            .severity = try arena.dupe(u8, sev),
                            .summary = try arena.dupe(u8, summary),
                        });
                    }
                }
            }
        }
    }
}

const OsvEventKind = enum(u8) {
    fixed = 0,
    limit = 1,
    introduced = 2,
    last_affected = 3,
};

const OsvEvent = struct {
    raw: []const u8,
    parsed: ?semver.Version,
    is_zero: bool,
    kind: OsvEventKind,

    fn lessThan(_: void, a: OsvEvent, b: OsvEvent) bool {
        if (a.is_zero != b.is_zero) return a.is_zero;
        if (a.parsed != null and b.parsed != null) {
            const ord = semver.compare(a.parsed.?, b.parsed.?);
            if (ord != .eq) return ord == .lt;
        } else {
            const ord = std.mem.order(u8, a.raw, b.raw);
            if (ord != .eq) return ord == .lt;
        }
        return @backingInt(a.kind) < @backingInt(b.kind);
    }
};

/// Converts OSV 1.x SEMVER/ECOSYSTEM range events into a SemVer disjunction string.
/// Sorts events by version first so interleaved/backported multi-branch events
/// (e.g. `[introduced 1.0, introduced 2.0, fixed 1.0.5, fixed 2.0.3]`) pair accurately.
fn osvEventsToRange(arena: Allocator, events: []const std.json.Value) Allocator.Error!?[]const u8 {
    var parsed_events: std.ArrayList(OsvEvent) = .empty;
    for (events) |ev| {
        if (ev != .object) continue;
        if (getJsonString(ev.object, "introduced")) |v| {
            try parsed_events.append(arena, .{
                .raw = v,
                .parsed = semver.Version.parse(v) catch null,
                .is_zero = std.mem.eql(u8, v, "0"),
                .kind = .introduced,
            });
        } else if (getJsonString(ev.object, "fixed")) |v| {
            try parsed_events.append(arena, .{
                .raw = v,
                .parsed = semver.Version.parse(v) catch null,
                .is_zero = false,
                .kind = .fixed,
            });
        } else if (getJsonString(ev.object, "limit")) |v| {
            try parsed_events.append(arena, .{
                .raw = v,
                .parsed = semver.Version.parse(v) catch null,
                .is_zero = false,
                .kind = .limit,
            });
        } else if (getJsonString(ev.object, "last_affected")) |v| {
            try parsed_events.append(arena, .{
                .raw = v,
                .parsed = semver.Version.parse(v) catch null,
                .is_zero = false,
                .kind = .last_affected,
            });
        }
    }
    if (parsed_events.items.len == 0) return null;

    var all_sortable = true;
    for (parsed_events.items) |pe| {
        if (!pe.is_zero and pe.parsed == null) {
            all_sortable = false;
            break;
        }
    }
    if (all_sortable) {
        std.mem.sortUnstable(OsvEvent, parsed_events.items, {}, OsvEvent.lessThan);
    }

    var branches: std.ArrayList([]const u8) = .empty;
    var cur_intro: ?OsvEvent = null;

    for (parsed_events.items) |ev| {
        switch (ev.kind) {
            .introduced => {
                // Keep earliest open `introduced` until closed by a subsequent `fixed`/`limit`/`last_affected`.
                if (cur_intro == null) cur_intro = ev;
            },
            .fixed, .limit => {
                if (cur_intro) |intro| {
                    const expr = if (intro.is_zero)
                        try arena.print("<{s}", .{ev.raw})
                    else
                        try arena.print(">={s} <{s}", .{ intro.raw, ev.raw });
                    try branches.append(arena, expr);
                    cur_intro = null;
                }
            },
            .last_affected => {
                if (cur_intro) |intro| {
                    const expr = if (intro.is_zero)
                        try arena.print("<={s}", .{ev.raw})
                    else
                        try arena.print(">={s} <={s}", .{ intro.raw, ev.raw });
                    try branches.append(arena, expr);
                    cur_intro = null;
                }
            },
        }
    }
    if (cur_intro) |intro| {
        const expr = if (intro.is_zero) "*" else try arena.print(">={s}", .{intro.raw});
        try branches.append(arena, expr);
    }

    if (branches.items.len == 0) return null;
    return try std.mem.join(arena, " || ", branches.items);
}

fn extractOsvSeverity(obj: std.json.ObjectMap) []const u8 {
    if (obj.get("database_specific")) |db| {
        if (db == .object) {
            if (getJsonString(db.object, "severity")) |s| return s;
        }
    }
    if (obj.get("severity")) |sev| {
        if (sev == .string) return sev.string;
        if (sev == .array and sev.array.items.len > 0 and sev.array.items[0] == .object) {
            if (getJsonString(sev.array.items[0].object, "score")) |sc| return sc;
        }
    }
    return "HIGH";
}

fn getJsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

/// Evaluates an SPDX license expression (`OR`, `AND`, `WITH`, parentheses) against `allowed_licenses`.
/// Strictly fail-closed: rejects malformed/unbalanced syntax and requires explicit allowlist approval
/// for `<base> WITH <exception>` clauses (bare `<base>` does NOT auto-approve arbitrary exceptions).
pub fn isLicenseAllowed(expr: []const u8, allowed_licenses: []const []const u8) bool {
    var parser: SpdxParser = .{ .src = expr, .allowed = allowed_licenses };
    const result = parser.parseOr(0) orelse return false;
    parser.skipWs();
    if (parser.pos != parser.src.len) return false;
    return result;
}

const SpdxParser = struct {
    const max_depth = 64;

    src: []const u8,
    pos: usize = 0,
    allowed: []const []const u8,

    fn skipWs(self: *SpdxParser) void {
        while (self.pos < self.src.len and std.ascii.isWhitespace(self.src[self.pos])) : (self.pos += 1) {}
    }

    fn peekToken(self: *SpdxParser) ?[]const u8 {
        const saved = self.pos;
        defer self.pos = saved;
        return self.nextToken();
    }

    fn nextToken(self: *SpdxParser) ?[]const u8 {
        self.skipWs();
        if (self.pos >= self.src.len) return null;
        if (self.src[self.pos] == '(' or self.src[self.pos] == ')') {
            const start = self.pos;
            self.pos += 1;
            return self.src[start..self.pos];
        }
        const start = self.pos;
        while (self.pos < self.src.len and
            !std.ascii.isWhitespace(self.src[self.pos]) and
            self.src[self.pos] != '(' and self.src[self.pos] != ')') : (self.pos += 1)
        {}
        return self.src[start..self.pos];
    }

    fn parseOr(self: *SpdxParser, depth: usize) ?bool {
        if (depth > max_depth) return null;
        var val = self.parseAnd(depth) orelse return null;
        while (self.peekToken()) |tok| {
            if (!std.ascii.eqlIgnoreCase(tok, "OR")) break;
            _ = self.nextToken();
            const rhs = self.parseAnd(depth) orelse return null;
            val = val or rhs;
        }
        return val;
    }

    fn parseAnd(self: *SpdxParser, depth: usize) ?bool {
        var val = self.parseAtom(depth) orelse return null;
        while (self.peekToken()) |tok| {
            if (!std.ascii.eqlIgnoreCase(tok, "AND")) break;
            _ = self.nextToken();
            const rhs = self.parseAtom(depth) orelse return null;
            val = val and rhs;
        }
        return val;
    }

    fn parseAtom(self: *SpdxParser, depth: usize) ?bool {
        const tok = self.nextToken() orelse return null;
        if (std.mem.eql(u8, tok, "(")) {
            const inner = self.parseOr(depth + 1) orelse return null;
            const close = self.nextToken() orelse return null;
            if (!std.mem.eql(u8, close, ")")) return null;
            return inner;
        }
        if (isSpdxKeywordOrParen(tok)) return null;

        // Handle `<base> WITH <exception>`: require explicit `"<base> WITH <exception>"` in allowlist.
        if (self.peekToken()) |next| {
            if (std.ascii.eqlIgnoreCase(next, "WITH")) {
                _ = self.nextToken();
                const exc = self.nextToken() orelse return null;
                if (isSpdxKeywordOrParen(exc)) return null;
                for (self.allowed) |a| {
                    if (matchesWithClause(a, tok, exc)) return true;
                }
                return false;
            }
        }

        for (self.allowed) |a| {
            if (std.ascii.eqlIgnoreCase(tok, a)) return true;
        }
        return false;
    }
};

fn isSpdxKeywordOrParen(tok: []const u8) bool {
    return std.mem.eql(u8, tok, "(") or
        std.mem.eql(u8, tok, ")") or
        std.ascii.eqlIgnoreCase(tok, "OR") or
        std.ascii.eqlIgnoreCase(tok, "AND") or
        std.ascii.eqlIgnoreCase(tok, "WITH");
}

fn matchesWithClause(allowed_entry: []const u8, base: []const u8, exc: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, allowed_entry, " \t\r\n");
    const a_base = it.next() orelse return false;
    const kw = it.next() orelse return false;
    const a_exc = it.next() orelse return false;
    if (it.next() != null) return false;
    return std.ascii.eqlIgnoreCase(kw, "WITH") and
        std.ascii.eqlIgnoreCase(a_base, base) and
        std.ascii.eqlIgnoreCase(a_exc, exc);
}

/// Audits all locked packages against OSV advisories, `yanked` flags, and SPDX license allowlists.
pub fn auditLockfile(gpa: Allocator, lockfile: *const lock_mod.Lockfile, opts: AuditOptions) !AuditReport {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var findings: std.ArrayList(AuditFinding) = .empty;
    var reported_vulns: std.StringHashMapUnmanaged(void) = .empty;
    defer reported_vulns.deinit(gpa);

    for (lockfile.packages) |pkg| {
        if (pkg.yanked) {
            try findings.append(arena, .{
                .kind = .yanked,
                .package_name = try arena.dupe(u8, pkg.name),
                .version = try arena.dupe(u8, pkg.version),
                .detail = "package version has been yanked in index",
            });
        }

        if (opts.allowed_licenses.len > 0) {
            const lic = pkg.license orelse "UNKNOWN";
            if (!isLicenseAllowed(lic, opts.allowed_licenses)) {
                try findings.append(arena, .{
                    .kind = .disallowed_license,
                    .package_name = try arena.dupe(u8, pkg.name),
                    .version = try arena.dupe(u8, pkg.version),
                    .detail = try arena.print("license '{s}' is not permitted by allowlist", .{lic}),
                });
            }
        }

        if (semver.Version.parse(pkg.version)) |pkg_ver| {
            for (opts.advisories) |adv| {
                if (!std.mem.eql(u8, adv.package, pkg.name)) continue;
                const range = semver.Range.parse(gpa, adv.affected_range) catch {
                    try findings.append(arena, .{
                        .kind = .invalid_advisory,
                        .package_name = try arena.dupe(u8, pkg.name),
                        .version = try arena.dupe(u8, pkg.version),
                        .detail = try arena.print("{s}: malformed affected range '{s}'", .{ adv.id, adv.affected_range }),
                    });
                    continue;
                };
                defer range.deinit(gpa);
                if (range.matchesIncludingPrerelease(pkg_ver)) {
                    const dedup_key = try arena.print("{s}\x1f{s}\x1f{s}", .{ adv.id, pkg.name, pkg.version });
                    const gop = try reported_vulns.getOrPut(gpa, dedup_key);
                    if (gop.found_existing) continue;
                    try findings.append(arena, .{
                        .kind = .vulnerability,
                        .package_name = try arena.dupe(u8, pkg.name),
                        .version = try arena.dupe(u8, pkg.version),
                        .detail = try arena.print("{s} [{s}]: {s}", .{ adv.id, adv.severity, adv.summary }),
                    });
                }
            }
        } else |_| {}
    }

    return .{
        .findings = try findings.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Exports a full-DAG SPDX 2.3 or CycloneDX 1.5 JSON SBOM from `lockfile`.
pub fn generateSbom(
    gpa: Allocator,
    project_name: []const u8,
    project_version: []const u8,
    lockfile: *const lock_mod.Lockfile,
    format: SbomFormat,
) Allocator.Error![]u8 {
    return switch (format) {
        .spdx => generateSpdx(gpa, project_name, project_version, lockfile),
        .cyclonedx => generateCycloneDx(gpa, project_name, project_version, lockfile),
    };
}

fn percentEncodeUriSegment(arena: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (raw) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~') {
            try out.append(arena, c);
        } else {
            try out.print(arena, "%{X:0>2}", .{c});
        }
    }
    return out.items;
}

fn generateSpdx(
    gpa: Allocator,
    project_name: []const u8,
    project_version: []const u8,
    lockfile: *const lock_mod.Lockfile,
) Allocator.Error![]u8 {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var id_by_hash: std.StringHashMapUnmanaged(usize) = .empty;
    defer id_by_hash.deinit(gpa);
    for (lockfile.packages, 0..) |pkg, idx| {
        try id_by_hash.put(gpa, pkg.zig_hash, idx);
    }

    const enc_proj = try percentEncodeUriSegment(arena, project_name);
    const enc_ver = try percentEncodeUriSegment(arena, project_version);
    const ns = try arena.print("https://rig.getzig.dev/spdx/{s}-{s}", .{ enc_proj, enc_ver });

    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    var jw: std.json.Stringify = .{ .writer = &aw.writer, .options = .{ .whitespace = .indent_2 } };

    jw.beginObject() catch return error.OutOfMemory;
    jw.objectField("spdxVersion") catch return error.OutOfMemory;
    jw.write("SPDX-2.3") catch return error.OutOfMemory;
    jw.objectField("dataLicense") catch return error.OutOfMemory;
    jw.write("CC0-1.0") catch return error.OutOfMemory;
    jw.objectField("SPDXID") catch return error.OutOfMemory;
    jw.write("SPDXRef-DOCUMENT") catch return error.OutOfMemory;
    jw.objectField("name") catch return error.OutOfMemory;
    jw.write(project_name) catch return error.OutOfMemory;
    jw.objectField("documentNamespace") catch return error.OutOfMemory;
    jw.write(ns) catch return error.OutOfMemory;

    // Fixed Unix epoch keeps SBOM bytes reproducible across runs.
    jw.objectField("creationInfo") catch return error.OutOfMemory;
    jw.write(.{
        .created = "1970-01-01T00:00:00Z",
        .creators = &[_][]const u8{"Tool: rig"},
    }) catch return error.OutOfMemory;

    jw.objectField("packages") catch return error.OutOfMemory;
    jw.beginArray() catch return error.OutOfMemory;
    jw.write(.{
        .SPDXID = "SPDXRef-Root",
        .name = project_name,
        .versionInfo = project_version,
        .downloadLocation = "NOASSERTION",
        .filesAnalyzed = false,
        .copyrightText = "NOASSERTION",
    }) catch return error.OutOfMemory;

    for (lockfile.packages, 0..) |pkg, idx| {
        const spdx_id = try arena.print("SPDXRef-Pkg-{d}", .{idx});
        const dl_loc = switch (pkg.source) {
            .remote => |r| if (r.url.len > 0) r.url else "NOASSERTION",
            .path => "NOASSERTION",
        };
        const lic = pkg.license orelse "NOASSERTION";
        const purl = try arena.print("pkg:zig/{s}@{s}", .{
            try percentEncodeUriSegment(arena, pkg.name),
            try percentEncodeUriSegment(arena, pkg.version),
        });
        jw.write(.{
            .SPDXID = spdx_id,
            .name = pkg.name,
            .versionInfo = pkg.version,
            .downloadLocation = dl_loc,
            .filesAnalyzed = false,
            .copyrightText = "NOASSERTION",
            .licenseConcluded = lic,
            .licenseDeclared = lic,
            .externalRefs = &[_]struct {
                referenceCategory: []const u8,
                referenceType: []const u8,
                referenceLocator: []const u8,
            }{.{
                .referenceCategory = "PACKAGE-MANAGER",
                .referenceType = "purl",
                .referenceLocator = purl,
            }},
        }) catch return error.OutOfMemory;
    }
    jw.endArray() catch return error.OutOfMemory;

    jw.objectField("relationships") catch return error.OutOfMemory;
    jw.beginArray() catch return error.OutOfMemory;
    jw.write(.{
        .spdxElementId = "SPDXRef-DOCUMENT",
        .relationshipType = "DESCRIBES",
        .relatedSpdxElement = "SPDXRef-Root",
    }) catch return error.OutOfMemory;
    var root_edges: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer root_edges.deinit(gpa);
    for (lockfile.root_deps) |rd| {
        if (id_by_hash.get(rd.zig_hash)) |tidx| {
            const gop = try root_edges.getOrPut(gpa, tidx);
            if (!gop.found_existing) {
                jw.write(.{
                    .spdxElementId = "SPDXRef-Root",
                    .relationshipType = "DEPENDS_ON",
                    .relatedSpdxElement = try arena.print("SPDXRef-Pkg-{d}", .{tidx}),
                }) catch return error.OutOfMemory;
            }
        }
    }
    for (lockfile.workspace_roots) |ws| {
        for (ws.deps) |wd| {
            if (id_by_hash.get(wd.zig_hash)) |tidx| {
                const gop = try root_edges.getOrPut(gpa, tidx);
                if (!gop.found_existing) {
                    jw.write(.{
                        .spdxElementId = "SPDXRef-Root",
                        .relationshipType = "DEPENDS_ON",
                        .relatedSpdxElement = try arena.print("SPDXRef-Pkg-{d}", .{tidx}),
                    }) catch return error.OutOfMemory;
                }
            }
        }
    }
    for (lockfile.packages, 0..) |pkg, idx| {
        const src_id = try arena.print("SPDXRef-Pkg-{d}", .{idx});
        for (pkg.deps) |d| {
            if (id_by_hash.get(d.zig_hash)) |tidx| {
                jw.write(.{
                    .spdxElementId = src_id,
                    .relationshipType = "DEPENDS_ON",
                    .relatedSpdxElement = try arena.print("SPDXRef-Pkg-{d}", .{tidx}),
                }) catch return error.OutOfMemory;
            }
        }
    }
    jw.endArray() catch return error.OutOfMemory;
    jw.endObject() catch return error.OutOfMemory;
    aw.writer.writeByte('\n') catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

fn generateCycloneDx(
    gpa: Allocator,
    project_name: []const u8,
    project_version: []const u8,
    lockfile: *const lock_mod.Lockfile,
) Allocator.Error![]u8 {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var known_hashes: std.StringHashMapUnmanaged(void) = .empty;
    defer known_hashes.deinit(gpa);
    for (lockfile.packages) |pkg| try known_hashes.put(gpa, pkg.zig_hash, {});

    const root_ref = try arena.print("pkg:zig/{s}@{s}", .{
        try percentEncodeUriSegment(arena, project_name),
        try percentEncodeUriSegment(arena, project_version),
    });

    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    var jw: std.json.Stringify = .{ .writer = &aw.writer, .options = .{ .whitespace = .indent_2 } };

    jw.beginObject() catch return error.OutOfMemory;
    jw.objectField("bomFormat") catch return error.OutOfMemory;
    jw.write("CycloneDX") catch return error.OutOfMemory;
    jw.objectField("specVersion") catch return error.OutOfMemory;
    jw.write("1.5") catch return error.OutOfMemory;
    jw.objectField("version") catch return error.OutOfMemory;
    jw.write(@as(u32, 1)) catch return error.OutOfMemory;

    jw.objectField("metadata") catch return error.OutOfMemory;
    jw.beginObject() catch return error.OutOfMemory;
    jw.objectField("component") catch return error.OutOfMemory;
    jw.beginObject() catch return error.OutOfMemory;
    jw.objectField("type") catch return error.OutOfMemory;
    jw.write("application") catch return error.OutOfMemory;
    jw.objectField("bom-ref") catch return error.OutOfMemory;
    jw.write(root_ref) catch return error.OutOfMemory;
    jw.objectField("name") catch return error.OutOfMemory;
    jw.write(project_name) catch return error.OutOfMemory;
    jw.objectField("version") catch return error.OutOfMemory;
    jw.write(project_version) catch return error.OutOfMemory;
    jw.endObject() catch return error.OutOfMemory;
    jw.endObject() catch return error.OutOfMemory;

    jw.objectField("components") catch return error.OutOfMemory;
    jw.beginArray() catch return error.OutOfMemory;
    for (lockfile.packages) |pkg| {
        const purl = try arena.print("pkg:zig/{s}@{s}", .{
            try percentEncodeUriSegment(arena, pkg.name),
            try percentEncodeUriSegment(arena, pkg.version),
        });
        jw.beginObject() catch return error.OutOfMemory;
        jw.objectField("type") catch return error.OutOfMemory;
        jw.write("library") catch return error.OutOfMemory;
        jw.objectField("bom-ref") catch return error.OutOfMemory;
        jw.write(pkg.zig_hash) catch return error.OutOfMemory;
        jw.objectField("name") catch return error.OutOfMemory;
        jw.write(pkg.name) catch return error.OutOfMemory;
        jw.objectField("version") catch return error.OutOfMemory;
        jw.write(pkg.version) catch return error.OutOfMemory;
        jw.objectField("purl") catch return error.OutOfMemory;
        jw.write(purl) catch return error.OutOfMemory;
        if (pkg.license) |lic| {
            jw.objectField("licenses") catch return error.OutOfMemory;
            jw.write(&[_]struct { expression: []const u8 }{.{ .expression = lic }}) catch return error.OutOfMemory;
        }
        if (pkg.source == .remote) {
            jw.objectField("externalReferences") catch return error.OutOfMemory;
            jw.write(&[_]struct { type: []const u8, url: []const u8 }{.{ .type = "distribution", .url = pkg.source.remote.url }}) catch return error.OutOfMemory;
        }
        jw.objectField("properties") catch return error.OutOfMemory;
        jw.write(&[_]struct { name: []const u8, value: []const u8 }{.{ .name = "zig:hash", .value = pkg.zig_hash }}) catch return error.OutOfMemory;
        jw.endObject() catch return error.OutOfMemory;
    }
    jw.endArray() catch return error.OutOfMemory;

    jw.objectField("dependencies") catch return error.OutOfMemory;
    jw.beginArray() catch return error.OutOfMemory;
    jw.beginObject() catch return error.OutOfMemory;
    jw.objectField("ref") catch return error.OutOfMemory;
    jw.write(root_ref) catch return error.OutOfMemory;
    jw.objectField("dependsOn") catch return error.OutOfMemory;
    jw.beginArray() catch return error.OutOfMemory;
    var cdx_root_deps: std.StringHashMapUnmanaged(void) = .empty;
    defer cdx_root_deps.deinit(gpa);
    for (lockfile.root_deps) |rd| {
        if (known_hashes.contains(rd.zig_hash)) {
            const gop = try cdx_root_deps.getOrPut(gpa, rd.zig_hash);
            if (!gop.found_existing) jw.write(rd.zig_hash) catch return error.OutOfMemory;
        }
    }
    for (lockfile.workspace_roots) |ws| {
        for (ws.deps) |wd| {
            if (known_hashes.contains(wd.zig_hash)) {
                const gop = try cdx_root_deps.getOrPut(gpa, wd.zig_hash);
                if (!gop.found_existing) jw.write(wd.zig_hash) catch return error.OutOfMemory;
            }
        }
    }
    jw.endArray() catch return error.OutOfMemory;
    jw.endObject() catch return error.OutOfMemory;

    for (lockfile.packages) |pkg| {
        jw.beginObject() catch return error.OutOfMemory;
        jw.objectField("ref") catch return error.OutOfMemory;
        jw.write(pkg.zig_hash) catch return error.OutOfMemory;
        jw.objectField("dependsOn") catch return error.OutOfMemory;
        jw.beginArray() catch return error.OutOfMemory;
        for (pkg.deps) |d| {
            if (known_hashes.contains(d.zig_hash)) jw.write(d.zig_hash) catch return error.OutOfMemory;
        }
        jw.endArray() catch return error.OutOfMemory;
        jw.endObject() catch return error.OutOfMemory;
    }
    jw.endArray() catch return error.OutOfMemory;
    jw.endObject() catch return error.OutOfMemory;
    aw.writer.writeByte('\n') catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

test "SPDX evaluator handles whitespace, nested parens, strict WITH clauses, and rejects bypasses" {
    try std.testing.expect(isLicenseAllowed("MIT OR Apache-2.0", &.{"MIT"}));
    // Strict WITH policy: bare `<base>` must NOT auto-approve `<base> WITH <exception>`.
    try std.testing.expect(!isLicenseAllowed("Apache-2.0 WITH LLVM-exception", &.{"Apache-2.0"}));
    try std.testing.expect(isLicenseAllowed("Apache-2.0 WITH LLVM-exception", &.{"Apache-2.0 WITH LLVM-exception"}));
    try std.testing.expect(isLicenseAllowed("Apache-2.0 WITH LLVM-exception", &.{"Apache-2.0\tWITH\tLLVM-exception"}));
    try std.testing.expect(!isLicenseAllowed("MIT WITH OR", &.{"MIT WITH OR"}));
    try std.testing.expect(!isLicenseAllowed("MIT AND GPL-3.0", &.{"MIT"}));
    // Regression: non-space whitespace + parens must NEVER bypass AND.
    try std.testing.expect(!isLicenseAllowed("(MIT OR GPL-3.0)\tAND\t(Apache-2.0)", &.{"MIT"}));
    try std.testing.expect(isLicenseAllowed("(MIT OR GPL-3.0)\tAND\t(Apache-2.0)", &.{ "MIT", "Apache-2.0" }));
    // Unbalanced parentheses fail closed.
    try std.testing.expect(!isLicenseAllowed("(MIT", &.{"MIT"}));
    try std.testing.expect(!isLicenseAllowed("MIT)", &.{"MIT"}));
    try std.testing.expect(!isLicenseAllowed("()", &.{"MIT"}));
}

test "OSV multi-branch interleaved events pair accurately without false positives" {
    const gpa = std.testing.allocator;
    const osv_multi =
        \\{
        \\  "id": "OSV-MULTI-1",
        \\  "summary": "Backported fix across 1.x and 2.x",
        \\  "affected": [{
        \\    "package": { "name": "demo", "ecosystem": "Zig" },
        \\    "ranges": [{
        \\      "type": "SEMVER",
        \\      "events": [
        \\        { "introduced": "1.0.0" },
        \\        { "introduced": "2.0.0" },
        \\        { "fixed": "1.0.5" },
        \\        { "fixed": "2.0.3" }
        \\      ]
        \\    }]
        \\  }]
        \\}
    ;
    var parsed = try parseAdvisoriesJson(gpa, osv_multi);
    defer parsed.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), parsed.items.len);

    // 1.5.0 is NOT affected (between fixed 1.0.5 and introduced 2.0.0); 2.0.1 IS affected.
    const pkgs_safe = [_]lock_mod.LockedPackage{.{
        .zig_hash = "demo-1.5.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        .name = "demo",
        .version = "1.5.0",
        .source = .{ .remote = .{ .url = "https://ex/demo.tar.gz" } },
    }};
    var rep_safe = try auditLockfile(gpa, &.{ .resolved_for_zig = "0.17.1", .packages = &pkgs_safe }, .{ .advisories = parsed.items });
    defer rep_safe.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 0), rep_safe.findings.len);

    const pkgs_vuln = [_]lock_mod.LockedPackage{.{
        .zig_hash = "demo-2.0.1-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        .name = "demo",
        .version = "2.0.1",
        .source = .{ .remote = .{ .url = "https://ex/demo.tar.gz" } },
    }};
    var rep_vuln = try auditLockfile(gpa, &.{ .resolved_for_zig = "0.17.1", .packages = &pkgs_vuln }, .{ .advisories = parsed.items });
    defer rep_vuln.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), rep_vuln.findings.len);
    try std.testing.expectEqual(AuditFinding.Kind.vulnerability, rep_vuln.findings[0].kind);
}

test "audit parses OSV 1.x (ignoring GIT ranges & foreign ecosystems), deduplicates findings, and exports valid SBOMs" {
    const gpa = std.testing.allocator;

    const pkgs = [_]lock_mod.LockedPackage{
        .{
            .zig_hash = "httpz-0.17.1-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            .name = "httpz",
            .version = "0.17.1",
            .license = "MIT OR Apache-2.0",
            .yanked = true,
            .source = .{ .remote = .{ .url = "https://ex/httpz.tar.gz" } },
            .deps = &.{
                .{ .name = "gpl_lib", .zig_hash = "gpl-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" },
                .{ .name = "dangling", .zig_hash = "missing-0.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" },
            },
        },
        .{
            .zig_hash = "gpl-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            .name = "gpl_lib",
            .version = "1.0.0",
            .license = "GPL-3.0",
            .source = .{ .remote = .{ .url = "https://ex/gpl.tar.gz" } },
        },
    };
    const lf: lock_mod.Lockfile = .{
        .resolved_for_zig = "0.17.1",
        .root_deps = &.{.{ .name = "httpz", .zig_hash = pkgs[0].zig_hash }},
        .packages = &pkgs,
    };

    const osv_json =
        \\{
        \\  "vulns": [
        \\    {
        \\      "id": "GHSA-xxxx-yyyy-zzzz",
        \\      "summary": "HTTP request smuggling",
        \\      "database_specific": { "severity": "CRITICAL" },
        \\      "affected": [
        \\        {
        \\          "package": { "name": "httpz", "ecosystem": "Zig" },
        \\          "ranges": [
        \\            { "type": "GIT", "events": [{ "introduced": "deadbeef" }] },
        \\            { "type": "SEMVER", "events": [{ "introduced": "0.17.0" }, { "fixed": "0.17.2" }] }
        \\          ],
        \\          "versions": ["0.17.1"]
        \\        },
        \\        {
        \\          "package": { "name": "httpz", "ecosystem": "npm" },
        \\          "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }] }]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;
    var parsed_adv = try parseAdvisoriesJson(gpa, osv_json);
    defer parsed_adv.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), parsed_adv.items.len);

    var report = try auditLockfile(gpa, &lf, .{
        .advisories = parsed_adv.items,
        .allowed_licenses = &.{"MIT"},
    });
    defer report.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 3), report.findings.len);
    var saw_yanked = false;
    var saw_vuln = false;
    var saw_lic = false;
    for (report.findings) |f| {
        switch (f.kind) {
            .yanked => saw_yanked = true,
            .vulnerability => saw_vuln = true,
            .disallowed_license => saw_lic = true,
            .invalid_advisory => {},
        }
    }
    try std.testing.expect(saw_yanked and saw_vuln and saw_lic);

    const spdx = try generateSbom(gpa, "demo\"app\x01", "0.1.0", &lf, .spdx);
    defer gpa.free(spdx);
    var spdx_val = try std.json.parseFromSlice(std.json.Value, gpa, spdx, .{});
    defer spdx_val.deinit();
    try std.testing.expectEqualStrings("SPDX-2.3", spdx_val.value.object.get("spdxVersion").?.string);
    const ns = spdx_val.value.object.get("documentNamespace").?.string;
    try std.testing.expect(std.mem.find(u8, ns, "%22") != null);
    try std.testing.expectEqual(@as(usize, 3), spdx_val.value.object.get("relationships").?.array.items.len);

    // Virtual workspace SBOM must include `workspace_roots` edges rather than leaving all packages orphaned.
    const ws_lf: lock_mod.Lockfile = .{
        .resolved_for_zig = "0.17.1",
        .workspace_roots = &.{.{ .member = "apps/a", .deps = &.{.{ .name = "httpz", .zig_hash = pkgs[0].zig_hash }} }},
        .packages = &pkgs,
    };
    const ws_spdx = try generateSbom(gpa, "ws", "0.1.0", &ws_lf, .spdx);
    defer gpa.free(ws_spdx);
    var ws_spdx_val = try std.json.parseFromSlice(std.json.Value, gpa, ws_spdx, .{});
    defer ws_spdx_val.deinit();
    try std.testing.expectEqual(@as(usize, 3), ws_spdx_val.value.object.get("relationships").?.array.items.len);

    const cdx = try generateSbom(gpa, "demo", "0.1.0", &lf, .cyclonedx);
    defer gpa.free(cdx);
    var cdx_val = try std.json.parseFromSlice(std.json.Value, gpa, cdx, .{});
    defer cdx_val.deinit();
    try std.testing.expectEqualStrings("CycloneDX", cdx_val.value.object.get("bomFormat").?.string);
    // Dangling dependency hash must be omitted from CycloneDX `dependsOn`.
    const dep_arr = cdx_val.value.object.get("dependencies").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), dep_arr[1].object.get("dependsOn").?.array.items.len);
}
