//! Standard `build.zig.zon` parser, format-preserving AST editor, and shared ZON primitives.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;
const fs_util = @import("fs_util.zig");
const hash_mod = @import("hash.zig");
const semver = @import("semver.zig");

pub const atomicWriteFile = fs_util.atomicWriteFile;

/// Shared ZON AST parsing error set reused by `zon`, `manifest`, `lock`, `index`, and `auth`.
pub const AstError = error{
    InvalidSyntax,
    InvalidField,
    OutOfMemory,
};

/// Shared read-only ZON AST reader hiding Zig token mechanics from higher-level parsers.
/// Returned slices are allocated in `arena` and must be freed by destroying the arena (not individually).
pub const AstReader = struct {
    ast: *const Ast,

    pub fn isString(self: AstReader, node: Ast.Node.Index) bool {
        const tag = self.ast.nodeTag(node);
        return tag == .string_literal or tag == .multiline_string_literal;
    }

    pub fn structFields(self: AstReader, buf: *[2]Ast.Node.Index, node: Ast.Node.Index) ?Ast.full.StructInit {
        return self.ast.fullStructInit(buf, node);
    }

    /// Precondition: `field_node` must be a field value node yielded by `fullStructInit`.
    pub fn fieldName(self: AstReader, arena: Allocator, field_node: Ast.Node.Index) AstError![]const u8 {
        // Struct initializer field layout in Zig AST: `.` (first-3), `name` (first-2), `=` (first-1), `value` (first).
        const first_tok = self.ast.firstToken(field_node);
        std.debug.assert(first_tok >= 3);
        return self.identToken(arena, first_tok - 2);
    }

    pub fn identToken(self: AstReader, arena: Allocator, tok: Ast.TokenIndex) AstError![]const u8 {
        const slice = self.ast.tokenSlice(tok);
        if (std.mem.startsWith(u8, slice, "@\"")) {
            return decodeStringLiteral(arena, slice[1..]);
        }
        return arena.dupe(u8, slice);
    }

    pub fn string(self: AstReader, arena: Allocator, node: Ast.Node.Index) AstError![]const u8 {
        return switch (self.ast.nodeTag(node)) {
            .string_literal => decodeStringLiteral(arena, self.ast.tokenSlice(self.ast.nodeMainToken(node))),
            .multiline_string_literal => {
                const first_tok = self.ast.firstToken(node);
                const last_tok = self.ast.lastToken(node);
                var out: std.ArrayList(u8) = .empty;
                var t = first_tok;
                while (t <= last_tok) : (t += 1) {
                    if (t > first_tok) try out.append(arena, '\n');
                    const raw_line = self.ast.tokenSlice(t);
                    const body = if (raw_line.len >= 2) raw_line[2..] else "";
                    try out.appendSlice(arena, std.mem.trimEnd(u8, body, "\r"));
                }
                return out.items;
            },
            else => error.InvalidField,
        };
    }

    pub fn enumOrString(self: AstReader, arena: Allocator, node: Ast.Node.Index) AstError![]const u8 {
        return switch (self.ast.nodeTag(node)) {
            .enum_literal => self.identToken(arena, self.ast.nodeMainToken(node)),
            .string_literal, .multiline_string_literal => self.string(arena, node),
            else => error.InvalidField,
        };
    }

    pub fn uint64(self: AstReader, node: Ast.Node.Index) AstError!u64 {
        if (self.ast.nodeTag(node) != .number_literal) return error.InvalidField;
        return std.fmt.parseInt(u64, self.ast.tokenSlice(self.ast.nodeMainToken(node)), 0) catch error.InvalidField;
    }

    pub fn boolean(self: AstReader, node: Ast.Node.Index) AstError!bool {
        if (self.ast.nodeTag(node) != .identifier) return error.InvalidField;
        const s = self.ast.tokenSlice(self.ast.nodeMainToken(node));
        if (std.mem.eql(u8, s, "true")) return true;
        if (std.mem.eql(u8, s, "false")) return false;
        return error.InvalidField;
    }

    pub fn stringArray(self: AstReader, arena: Allocator, node: Ast.Node.Index, out: *std.ArrayList([]const u8)) AstError!void {
        var buf: [2]Ast.Node.Index = undefined;
        const arr = self.ast.fullArrayInit(&buf, node) orelse return error.InvalidField;
        for (arr.ast.elements) |elem| {
            try out.append(arena, try self.string(arena, elem));
        }
    }
};

/// Decodes a quoted Zig string literal token (including escape sequences) into `arena`.
/// Returned slice is arena-backed and must not be freed individually.
pub fn decodeStringLiteral(arena: Allocator, slice: []const u8) AstError![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    const res = std.zig.string_literal.parseWrite(&aw.writer, slice) catch return error.OutOfMemory;
    if (res == .failure) return error.InvalidSyntax;
    return aw.written();
}

/// Formats an identifier as a valid ZON key (escaping keywords and non-identifier chars via `@"..."`).
pub fn formatZonKey(arena: Allocator, ident: []const u8) Allocator.Error![]const u8 {
    return arena.print("{f}", .{std.zig.fmtId(ident)});
}

/// Formats a UTF-8 byte slice as a valid quoted ZON string literal.
pub fn formatZonString(allocator: Allocator, raw: []const u8) Allocator.Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    aw.writer.writeByte('"') catch return error.OutOfMemory;
    std.zig.stringEscape(raw, &aw.writer) catch return error.OutOfMemory;
    aw.writer.writeByte('"') catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

/// Convenience helper parsing a ZON document into an AST and validating the root struct initializer.
pub const ParsedZon = struct {
    source_z: [:0]u8,
    ast: Ast,
    root_node: Ast.Node.Index,

    pub fn parse(gpa: Allocator, source: []const u8) error{ InvalidSyntax, InvalidRoot, OutOfMemory }!ParsedZon {
        const source_z = try gpa.dupeSentinel(u8, source, 0);
        errdefer gpa.free(source_z);

        var ast = try Ast.parse(gpa, source_z, .{ .mode = .zon });
        errdefer ast.deinit(gpa);
        if (ast.errors.len > 0) return error.InvalidSyntax;

        const root_node = ast.nodeData(.root).node;
        var root_buf: [2]Ast.Node.Index = undefined;
        const root_init = ast.fullStructInit(&root_buf, root_node) orelse return error.InvalidRoot;
        if (root_init.ast.type_expr != .none) return error.InvalidRoot;

        return .{
            .source_z = source_z,
            .ast = ast,
            .root_node = root_node,
        };
    }

    pub fn rootStruct(self: *const ParsedZon, buf: *[2]Ast.Node.Index) Ast.full.StructInit {
        return self.ast.fullStructInit(buf, self.root_node).?;
    }

    pub fn reader(self: *const ParsedZon) AstReader {
        return .{ .ast = &self.ast };
    }

    pub fn deinit(self: *ParsedZon, gpa: Allocator) void {
        self.ast.deinit(gpa);
        gpa.free(self.source_z);
        self.* = undefined;
    }
};

pub const Dependency = struct {
    name: []const u8,
    lazy: bool = false,
    source: Source,

    /// Remote (`url` + optional `hash`) and local (`path`) are mutually exclusive.
    pub const Source = union(enum) {
        remote: Remote,
        path: []const u8,
    };

    pub const Remote = struct {
        url: []const u8,
        hash: ?hash_mod.PackageHash = null,

        pub fn hashSlice(self: *const Remote) ?[]const u8 {
            return if (self.hash) |*h| h.slice() else null;
        }
    };
};

pub const Manifest = struct {
    name: []const u8,
    version_raw: []const u8,
    version: semver.Version,
    fingerprint: ?hash_mod.Fingerprint,
    minimum_zig_version_raw: ?[]const u8,
    minimum_zig_version: ?semver.Version,
    paths: []const []const u8,
    dependencies: []const Dependency,
    arena_state: std.heap.ArenaAllocator.State,

    pub const ParseError = error{
        InvalidSyntax,
        InvalidRoot,
        InvalidField,
        MissingName,
        MissingVersion,
        InvalidVersion,
        InvalidFingerprint,
        InvalidHash,
        InvalidDependency,
        DuplicateDependency,
        ConflictingDependencySource,
        MissingDependencySource,
        OutOfMemory,
    };

    /// Parses standard `build.zig.zon`; unknown top-level fields are tolerated for forward compatibility.
    pub fn parse(gpa: Allocator, source: []const u8) ParseError!Manifest {
        var pz = try ParsedZon.parse(gpa, source);
        defer pz.deinit(gpa);

        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();
        const reader = pz.reader();

        var root_buf: [2]Ast.Node.Index = undefined;
        const root_struct = pz.rootStruct(&root_buf);

        var name: ?[]const u8 = null;
        var version_raw: ?[]const u8 = null;
        var version: ?semver.Version = null;
        var fingerprint: ?hash_mod.Fingerprint = null;
        var min_zig_raw: ?[]const u8 = null;
        var min_zig: ?semver.Version = null;
        var paths: std.ArrayList([]const u8) = .empty;
        var deps: std.ArrayList(Dependency) = .empty;

        for (root_struct.ast.fields) |field_node| {
            const field_name = try reader.fieldName(arena, field_node);

            if (std.mem.eql(u8, field_name, "name")) {
                name = reader.enumOrString(arena, field_node) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidField,
                };
            } else if (std.mem.eql(u8, field_name, "version")) {
                const v_str = try reader.string(arena, field_node);
                version_raw = v_str;
                version = semver.Version.parse(v_str) catch return error.InvalidVersion;
            } else if (std.mem.eql(u8, field_name, "fingerprint")) {
                const raw = reader.uint64(field_node) catch return error.InvalidFingerprint;
                fingerprint = hash_mod.Fingerprint.fromInt(raw);
            } else if (std.mem.eql(u8, field_name, "minimum_zig_version")) {
                const v_str = try reader.string(arena, field_node);
                min_zig_raw = v_str;
                min_zig = semver.Version.parse(v_str) catch return error.InvalidVersion;
            } else if (std.mem.eql(u8, field_name, "paths")) {
                try reader.stringArray(arena, field_node, &paths);
            } else if (std.mem.eql(u8, field_name, "dependencies")) {
                try parseDependencies(arena, reader, field_node, &deps);
            }
        }

        const final_name = name orelse return error.MissingName;
        const final_ver_raw = version_raw orelse return error.MissingVersion;
        const final_ver = version orelse return error.MissingVersion;

        return .{
            .name = final_name,
            .version_raw = final_ver_raw,
            .version = final_ver,
            .fingerprint = fingerprint,
            .minimum_zig_version_raw = min_zig_raw,
            .minimum_zig_version = min_zig,
            .paths = try paths.toOwnedSlice(arena),
            .dependencies = try deps.toOwnedSlice(arena),
            .arena_state = arena_inst.state,
        };
    }

    pub fn deinit(self: *Manifest, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }

    pub fn findDependency(self: *const Manifest, dep_name: []const u8) ?Dependency {
        for (self.dependencies) |d| {
            if (std.mem.eql(u8, d.name, dep_name)) return d;
        }
        return null;
    }
};

pub const DependencyPatch = struct {
    url: ?[]const u8 = null,
    hash: ?[]const u8 = null,
    clear_hash: bool = false,
    path: ?[]const u8 = null,
    lazy: ?bool = null,
};

pub const EditError = error{
    InvalidSyntax,
    InvalidRoot,
    MissingDependenciesSection,
    DependencyNotFound,
    CannotPatchPathAsRemote,
    MissingTargetField,
    OutOfMemory,
};

const SpanEdit = struct {
    start: usize,
    end: usize,
    replacement: []const u8,
};

/// Updates fields on an existing dependency entry with minimal byte diff, preserving comments and layout.
pub fn editDependency(
    gpa: Allocator,
    source: []const u8,
    dep_name: []const u8,
    patch: DependencyPatch,
) EditError![]u8 {
    var pz = try ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);

    const deps_node = (try findStructField(reader, arena, root_struct, "dependencies")) orelse {
        return error.MissingDependenciesSection;
    };
    var deps_buf: [2]Ast.Node.Index = undefined;
    const deps_struct = reader.structFields(&deps_buf, deps_node) orelse return error.MissingDependenciesSection;

    const dep_node = (try findStructField(reader, arena, deps_struct, dep_name)) orelse {
        return error.DependencyNotFound;
    };
    return editDependencyNode(gpa, arena, source, &pz.ast, reader, dep_node, patch);
}

/// Inserts a new dependency entry or updates an existing one in `.dependencies` in a single AST pass.
pub fn upsertDependency(
    gpa: Allocator,
    source: []const u8,
    dep: Dependency,
) EditError![]u8 {
    var pz = try ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);

    if (try findStructField(reader, arena, root_struct, "dependencies")) |deps_node| {
        var deps_buf: [2]Ast.Node.Index = undefined;
        const deps_struct = reader.structFields(&deps_buf, deps_node) orelse return error.InvalidRoot;

        if (try findStructField(reader, arena, deps_struct, dep.name)) |existing_node| {
            const patch: DependencyPatch = switch (dep.source) {
                .remote => |*r| .{
                    .url = r.url,
                    .hash = r.hashSlice(),
                    .clear_hash = r.hash == null,
                    .lazy = dep.lazy,
                },
                .path => |p| .{ .path = p, .lazy = dep.lazy },
            };
            if (editDependencyNode(gpa, arena, source, &pz.ast, reader, existing_node, patch)) |edited| {
                return edited;
            } else |err| switch (err) {
                error.CannotPatchPathAsRemote, error.MissingTargetField => {},
                else => return err,
            }

            // Incompatible source kind (e.g. path <-> remote): replace entry value in place.
            const indent = detectFieldIndent(source, existing_node, &pz.ast);
            const body = try renderDependencyValue(arena, dep, indent);
            const span = nodeByteSpan(&pz.ast, existing_node);
            return applySpanEdits(gpa, source, &.{.{
                .start = span.start,
                .end = span.end,
                .replacement = body,
            }});
        }

        const key = try formatZonKey(arena, dep.name);
        const entry_indent = if (deps_struct.ast.fields.len > 0)
            detectFieldIndent(source, deps_struct.ast.fields[0], &pz.ast)
        else
            "        ";
        const val_body = try renderDependencyValue(arena, dep, entry_indent);
        return insertFieldIntoStruct(gpa, arena, source, &pz.ast, deps_node, deps_struct, key, val_body, "    ");
    }

    const entry_text = try renderDependencyEntry(arena, dep, "        ");
    const section_val = try arena.print(".{{\n{s}    }}", .{entry_text});
    return insertFieldIntoStruct(gpa, arena, source, &pz.ast, pz.root_node, root_struct, "dependencies", section_val, "");
}

/// Removes a dependency entry from `.dependencies`, preserving surrounding comments and single-line layouts.
pub fn removeDependency(gpa: Allocator, source: []const u8, dep_name: []const u8) EditError![]u8 {
    return removeSectionEntry(gpa, source, "dependencies", dep_name);
}

/// Upserts a top-level field in a ZON root struct with minimal byte diff, preserving comments,
/// key order, and unknown future fields.
pub fn upsertTopLevelField(
    gpa: Allocator,
    source: []const u8,
    field_name: []const u8,
    value_zon: []const u8,
) EditError![]u8 {
    var pz = try ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);

    if (try findStructField(reader, arena, root_struct, field_name)) |existing_node| {
        const span = nodeByteSpan(&pz.ast, existing_node);
        return applySpanEdits(gpa, source, &.{.{
            .start = span.start,
            .end = span.end,
            .replacement = value_zon,
        }});
    }

    const key = try formatZonKey(arena, field_name);
    return insertFieldIntoStruct(gpa, arena, source, &pz.ast, pz.root_node, root_struct, key, value_zon, "");
}

/// Formats a ZON string tuple literal (`.{}` or multiline `.{\n...}`) matching `zig fmt` style.
pub fn formatZonStringArray(gpa: Allocator, items: []const []const u8, indent: []const u8) Allocator.Error![]u8 {
    if (items.len == 0) return gpa.dupe(u8, ".{}");

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    try out.appendSlice(gpa, ".{\n");
    for (items) |item| {
        const escaped = try formatZonString(gpa, item);
        defer gpa.free(escaped);
        try out.print(gpa, "{s}    {s},\n", .{ indent, escaped });
    }
    try out.print(gpa, "{s}}}", .{indent});
    return out.toOwnedSlice(gpa);
}

/// Generates a minimal `build.zig.zon` carrier when one does not yet exist on disk.
/// Rejects names that are invalid Zig 0.17 package identifiers (e.g. hyphens, keywords, >32 bytes).
pub fn renderMinimalBuildZon(
    gpa: Allocator,
    name: []const u8,
    version: []const u8,
    fingerprint: ?hash_mod.Fingerprint,
    minimum_zig_version: ?[]const u8,
    paths: []const []const u8,
) error{ InvalidPackageName, OutOfMemory }![]u8 {
    if (!hash_mod.isValidPackageName(name) or std.ascii.isDigit(name[0]) or std.zig.Token.getKeyword(name) != null) {
        return error.InvalidPackageName;
    }

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    try out.appendSlice(gpa, "// Managed by rig (edit rig.zon and run 'rig sync')\n");
    try out.appendSlice(gpa, ".{\n");
    try out.print(gpa, "    .name = .{s},\n", .{name});
    try out.print(gpa, "    .version = {s},\n", .{try formatZonString(arena, version)});
    if (fingerprint) |fp| {
        try out.print(gpa, "    .fingerprint = 0x{x},\n", .{fp.int()});
    }
    if (minimum_zig_version) |mzv| {
        try out.print(gpa, "    .minimum_zig_version = {s},\n", .{try formatZonString(arena, mzv)});
    }
    const paths_lit = try formatZonStringArray(arena, paths, "    ");
    try out.print(gpa, "    .paths = {s},\n", .{paths_lit});
    try out.appendSlice(gpa, "}\n");
    return out.toOwnedSlice(gpa);
}

/// Upserts a named entry inside any top-level struct section (e.g. `rig.zon`'s `dependencies` or `patches`),
/// preserving comments and existing formatting across the rest of the file.
pub fn upsertSectionEntry(
    gpa: Allocator,
    source: []const u8,
    section_name: []const u8,
    entry_name: []const u8,
    value_zon: []const u8,
) EditError![]u8 {
    var pz = try ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);
    const key = try formatZonKey(arena, entry_name);

    if (try findStructField(reader, arena, root_struct, section_name)) |sec_node| {
        var sec_buf: [2]Ast.Node.Index = undefined;
        const sec_struct = reader.structFields(&sec_buf, sec_node) orelse return error.InvalidRoot;

        if (try findStructField(reader, arena, sec_struct, entry_name)) |existing_node| {
            const span = nodeByteSpan(&pz.ast, existing_node);
            return applySpanEdits(gpa, source, &.{.{
                .start = span.start,
                .end = span.end,
                .replacement = value_zon,
            }});
        }

        return insertFieldIntoStruct(gpa, arena, source, &pz.ast, sec_node, sec_struct, key, value_zon, "    ");
    }

    const sec_key = try formatZonKey(arena, section_name);
    const sec_val = try arena.print(".{{\n        .{s} = {s},\n    }}", .{ key, value_zon });
    return insertFieldIntoStruct(gpa, arena, source, &pz.ast, pz.root_node, root_struct, sec_key, sec_val, "");
}

/// Removes a named entry from any top-level struct section, preserving surrounding comments and layout.
pub fn removeSectionEntry(
    gpa: Allocator,
    source: []const u8,
    section_name: []const u8,
    entry_name: []const u8,
) EditError![]u8 {
    var pz = try ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);
    const sec_node = (try findStructField(reader, arena, root_struct, section_name)) orelse return error.DependencyNotFound;
    var sec_buf: [2]Ast.Node.Index = undefined;
    const sec_struct = reader.structFields(&sec_buf, sec_node) orelse return error.DependencyNotFound;
    const target_node = (try findStructField(reader, arena, sec_struct, entry_name)) orelse return error.DependencyNotFound;

    const span = fieldRemovalSpan(source, &pz.ast, target_node);
    return applySpanEdits(gpa, source, &.{.{ .start = span.start, .end = span.end, .replacement = "" }});
}

/// Computes the byte range removing a struct field cleanly, including trailing comma and
/// whole-line whitespace/trailing comment when the field occupies its own line.
fn fieldRemovalSpan(source: []const u8, ast: *const Ast, target_node: Ast.Node.Index) struct { start: usize, end: usize } {
    const first_tok = ast.firstToken(target_node);
    std.debug.assert(first_tok >= 3);
    const dot_pos = ast.tokenStart(first_tok - 3);
    const field_end_tok = ast.lastToken(target_node);
    const line_start = findLineStart(source, dot_pos);
    const own_line = isBlankSlice(source[line_start..dot_pos]);

    var start = if (own_line) line_start else dot_pos;
    var end = ast.tokenStart(field_end_tok) + ast.tokenSlice(field_end_tok).len;
    while (end < source.len and (source[end] == ' ' or source[end] == '\t')) : (end += 1) {}
    if (end < source.len and source[end] == ',') end += 1;

    if (own_line) {
        while (end < source.len and (source[end] == ' ' or source[end] == '\t')) : (end += 1) {}
        // Consume any trailing same-line `// ...` comment attached to the removed field.
        if (end + 1 < source.len and source[end] == '/' and source[end + 1] == '/') {
            while (end < source.len and source[end] != '\n' and source[end] != '\r') : (end += 1) {}
        }
        if (end < source.len and source[end] == '\r') end += 1;
        if (end < source.len and source[end] == '\n') end += 1;
    } else {
        while (end < source.len and (source[end] == ' ' or source[end] == '\t')) : (end += 1) {}
        if (start > 0 and (source[start - 1] == ' ' or source[start - 1] == '\t')) start -= 1;
    }
    return .{ .start = start, .end = end };
}

fn editDependencyNode(
    gpa: Allocator,
    arena: Allocator,
    source: []const u8,
    ast: *const Ast,
    reader: AstReader,
    dep_node: Ast.Node.Index,
    patch: DependencyPatch,
) EditError![]u8 {
    if (patch.path != null and (patch.url != null or patch.hash != null)) {
        return error.CannotPatchPathAsRemote;
    }

    var dep_buf: [2]Ast.Node.Index = undefined;
    const dep_struct = reader.structFields(&dep_buf, dep_node) orelse return error.InvalidRoot;

    const url_node = try findStructField(reader, arena, dep_struct, "url");
    const hash_node = try findStructField(reader, arena, dep_struct, "hash");
    const path_node = try findStructField(reader, arena, dep_struct, "path");
    const lazy_node = try findStructField(reader, arena, dep_struct, "lazy");

    if (path_node != null and (patch.url != null or patch.hash != null)) {
        return error.CannotPatchPathAsRemote;
    }
    if (url_node != null and patch.path != null) {
        return error.CannotPatchPathAsRemote;
    }

    var edits: std.ArrayList(SpanEdit) = .empty;
    defer edits.deinit(gpa);
    var insert_state: FieldInsertState = .{};

    if (patch.url) |new_url| {
        const node = url_node orelse return error.MissingTargetField;
        const span = nodeByteSpan(ast, node);
        try edits.append(gpa, .{
            .start = span.start,
            .end = span.end,
            .replacement = try formatZonString(arena, new_url),
        });
    }

    if (patch.hash) |new_hash| {
        const formatted = try formatZonString(arena, new_hash);
        if (hash_node) |node| {
            const span = nodeByteSpan(ast, node);
            try edits.append(gpa, .{ .start = span.start, .end = span.end, .replacement = formatted });
        } else {
            try appendStructFieldEdit(gpa, arena, source, ast, dep_node, dep_struct, "hash", formatted, "        ", &edits, &insert_state);
        }
    } else if (patch.clear_hash) {
        if (hash_node) |node| {
            const span = fieldRemovalSpan(source, ast, node);
            try edits.append(gpa, .{ .start = span.start, .end = span.end, .replacement = "" });
        }
    }

    if (patch.path) |new_path| {
        const node = path_node orelse return error.MissingTargetField;
        const span = nodeByteSpan(ast, node);
        try edits.append(gpa, .{
            .start = span.start,
            .end = span.end,
            .replacement = try formatZonString(arena, new_path),
        });
    }

    if (patch.lazy) |new_lazy| {
        const val_s = if (new_lazy) "true" else "false";
        if (lazy_node) |node| {
            const span = nodeByteSpan(ast, node);
            try edits.append(gpa, .{ .start = span.start, .end = span.end, .replacement = val_s });
        } else if (new_lazy) {
            try appendStructFieldEdit(gpa, arena, source, ast, dep_node, dep_struct, "lazy", val_s, "        ", &edits, &insert_state);
        }
    }

    return applySpanEdits(gpa, source, edits.items);
}

const FieldInsertState = struct {
    added_trailing_comma: bool = false,
    inline_inserts: usize = 0,
};

fn insertFieldIntoStruct(
    gpa: Allocator,
    arena: Allocator,
    source: []const u8,
    ast: *const Ast,
    struct_node: Ast.Node.Index,
    struct_init: Ast.full.StructInit,
    formatted_key: []const u8,
    value_lit: []const u8,
    close_indent: []const u8,
) Allocator.Error![]u8 {
    const span = nodeByteSpan(ast, struct_node);
    const is_multiline = std.mem.findScalar(u8, source[span.start..span.end], '\n') != null;

    var edits: std.ArrayList(SpanEdit) = .empty;
    defer edits.deinit(gpa);

    if (!is_multiline and struct_init.ast.fields.len == 0) {
        // Expand single-line empty `.{}` into clean multiline block.
        const snippet = try arena.print(".{{\n{s}    .{s} = {s},\n{s}}}", .{ close_indent, formatted_key, value_lit, close_indent });
        try edits.append(gpa, .{ .start = span.start, .end = span.end, .replacement = snippet });
    } else {
        var state: FieldInsertState = .{};
        try appendStructFieldEdit(gpa, arena, source, ast, struct_node, struct_init, formatted_key, value_lit, close_indent, &edits, &state);
    }

    return applySpanEdits(gpa, source, edits.items);
}

/// Shared single/multiline field insertion logic for both `insertFieldIntoStruct` and `editDependencyNode`.
fn appendStructFieldEdit(
    gpa: Allocator,
    arena: Allocator,
    source: []const u8,
    ast: *const Ast,
    struct_node: Ast.Node.Index,
    struct_init: Ast.full.StructInit,
    formatted_key: []const u8,
    value_lit: []const u8,
    close_indent: []const u8,
    edits: *std.ArrayList(SpanEdit),
    state: *FieldInsertState,
) Allocator.Error!void {
    const span = nodeByteSpan(ast, struct_node);
    const close_pos = ast.tokenStart(ast.lastToken(struct_node));
    const is_multiline = std.mem.findScalar(u8, source[span.start..span.end], '\n') != null;

    if (is_multiline) {
        if (!state.added_trailing_comma) {
            try ensureTrailingCommaEdit(gpa, source, ast, struct_init, close_pos, edits);
            state.added_trailing_comma = true;
        }
        const indent = if (struct_init.ast.fields.len > 0)
            detectFieldIndent(source, struct_init.ast.fields[0], ast)
        else
            try arena.print("{s}    ", .{close_indent});
        const close_line_start = findLineStart(source, close_pos);
        if (isBlankSlice(source[close_line_start..close_pos])) {
            const snippet = try arena.print("{s}.{s} = {s},\n", .{ indent, formatted_key, value_lit });
            try edits.append(gpa, .{ .start = close_line_start, .end = close_line_start, .replacement = snippet });
        } else {
            // Closing `}` shares a line with the last field; break onto a fresh line right before `}`.
            const snippet = try arena.print("\n{s}.{s} = {s},\n{s}", .{ indent, formatted_key, value_lit, close_indent });
            try edits.append(gpa, .{ .start = close_pos, .end = close_pos, .replacement = snippet });
        }
    } else {
        // Single-line struct: insert inline before closing `}`, avoiding double commas when a trailing comma exists.
        var pos = close_pos;
        while (pos > span.start and (source[pos - 1] == ' ' or source[pos - 1] == '\t')) : (pos -= 1) {}
        const needs_comma = if (state.inline_inserts == 0)
            !hasTrailingComma(source, ast, struct_init, close_pos)
        else
            true;
        state.inline_inserts += 1;
        const snippet = if (needs_comma)
            try arena.print(", .{s} = {s}", .{ formatted_key, value_lit })
        else
            try arena.print(" .{s} = {s}", .{ formatted_key, value_lit });
        try edits.append(gpa, .{ .start = pos, .end = pos, .replacement = snippet });
    }
}

fn hasTrailingComma(source: []const u8, ast: *const Ast, struct_init: Ast.full.StructInit, close_pos: usize) bool {
    if (struct_init.ast.fields.len == 0) return true;
    const last_field = struct_init.ast.fields[struct_init.ast.fields.len - 1];
    const last_tok = ast.lastToken(last_field);
    const after_last = ast.tokenStart(last_tok) + ast.tokenSlice(last_tok).len;
    if (after_last >= close_pos) return false;
    // Scan skipping comments and whitespace between last field token and `}`.
    var i = after_last;
    while (i < close_pos) : (i += 1) {
        if (source[i] == ',') return true;
        if (i + 1 < close_pos and source[i] == '/' and source[i + 1] == '/') {
            while (i < close_pos and source[i] != '\n') : (i += 1) {}
        }
    }
    return false;
}

fn ensureTrailingCommaEdit(
    gpa: Allocator,
    source: []const u8,
    ast: *const Ast,
    struct_init: Ast.full.StructInit,
    close_pos: usize,
    edits: *std.ArrayList(SpanEdit),
) Allocator.Error!void {
    if (struct_init.ast.fields.len == 0 or hasTrailingComma(source, ast, struct_init, close_pos)) return;
    const last_field = struct_init.ast.fields[struct_init.ast.fields.len - 1];
    const last_tok = ast.lastToken(last_field);
    const comma_pos = ast.tokenStart(last_tok) + ast.tokenSlice(last_tok).len;
    try edits.append(gpa, .{ .start = comma_pos, .end = comma_pos, .replacement = "," });
}

fn renderDependencyEntry(arena: Allocator, dep: Dependency, indent: []const u8) Allocator.Error![]const u8 {
    const key = try formatZonKey(arena, dep.name);
    const val = try renderDependencyValue(arena, dep, indent);
    return arena.print("{s}.{s} = {s},\n", .{ indent, key, val });
}

fn renderDependencyValue(arena: Allocator, dep: Dependency, indent: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, ".{\n");
    switch (dep.source) {
        .remote => |*r| {
            try out.print(arena, "{s}    .url = {s},\n", .{ indent, try formatZonString(arena, r.url) });
            if (r.hashSlice()) |h| {
                try out.print(arena, "{s}    .hash = {s},\n", .{ indent, try formatZonString(arena, h) });
            }
        },
        .path => |p| {
            try out.print(arena, "{s}    .path = {s},\n", .{ indent, try formatZonString(arena, p) });
        },
    }
    if (dep.lazy) {
        try out.print(arena, "{s}    .lazy = true,\n", .{indent});
    }
    try out.print(arena, "{s}}}", .{indent});
    return out.items;
}

fn applySpanEdits(gpa: Allocator, source: []const u8, raw_edits: []const SpanEdit) Allocator.Error![]u8 {
    const edits = try gpa.dupe(SpanEdit, raw_edits);
    defer gpa.free(edits);

    // Stable sort preserves insertion order when multiple fields are inserted at the same position.
    std.mem.sort(SpanEdit, edits, {}, struct {
        fn lessThan(_: void, a: SpanEdit, b: SpanEdit) bool {
            return a.start < b.start;
        }
    }.lessThan);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    var cursor: usize = 0;
    for (edits) |e| {
        std.debug.assert(e.start >= cursor and e.end >= e.start and e.end <= source.len);
        try out.appendSlice(gpa, source[cursor..e.start]);
        try out.appendSlice(gpa, e.replacement);
        cursor = e.end;
    }
    try out.appendSlice(gpa, source[cursor..]);
    return out.toOwnedSlice(gpa);
}

fn nodeByteSpan(ast: *const Ast, node: Ast.Node.Index) struct { start: usize, end: usize } {
    const first_tok = ast.firstToken(node);
    const last_tok = ast.lastToken(node);
    return .{
        .start = ast.tokenStart(first_tok),
        .end = ast.tokenStart(last_tok) + ast.tokenSlice(last_tok).len,
    };
}

fn detectFieldIndent(source: []const u8, field_node: Ast.Node.Index, ast: *const Ast) []const u8 {
    const first_tok = ast.firstToken(field_node);
    std.debug.assert(first_tok >= 3);
    const dot_pos = ast.tokenStart(first_tok - 3);
    const line_start = findLineStart(source, dot_pos);
    const slice = source[line_start..dot_pos];
    return if (isBlankSlice(slice)) slice else "        ";
}

fn isBlankSlice(s: []const u8) bool {
    for (s) |c| {
        if (c != ' ' and c != '\t') return false;
    }
    return true;
}

fn findLineStart(source: []const u8, pos: usize) usize {
    var i = pos;
    while (i > 0 and source[i - 1] != '\n') : (i -= 1) {}
    return i;
}

fn findStructField(
    reader: AstReader,
    arena: Allocator,
    struct_init: Ast.full.StructInit,
    target_name: []const u8,
) EditError!?Ast.Node.Index {
    for (struct_init.ast.fields) |field_node| {
        const field_name = reader.fieldName(arena, field_node) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidSyntax, error.InvalidField => return error.InvalidSyntax,
        };
        if (std.mem.eql(u8, field_name, target_name)) return field_node;
    }
    return null;
}

fn parseDependencies(
    arena: Allocator,
    reader: AstReader,
    node: Ast.Node.Index,
    out: *std.ArrayList(Dependency),
) Manifest.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const struct_init = reader.structFields(&buf, node) orelse return error.InvalidDependency;
    for (struct_init.ast.fields) |field_node| {
        const dep_name = try reader.fieldName(arena, field_node);
        for (out.items) |existing| {
            if (std.mem.eql(u8, existing.name, dep_name)) return error.DuplicateDependency;
        }
        try out.append(arena, try parseDependency(arena, reader, dep_name, field_node));
    }
}

fn parseDependency(
    arena: Allocator,
    reader: AstReader,
    dep_name: []const u8,
    node: Ast.Node.Index,
) Manifest.ParseError!Dependency {
    var buf: [2]Ast.Node.Index = undefined;
    const struct_init = reader.structFields(&buf, node) orelse return error.InvalidDependency;

    var url: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    var raw_hash: ?[]const u8 = null;
    var lazy = false;

    for (struct_init.ast.fields) |field_node| {
        const field_name = try reader.fieldName(arena, field_node);

        if (std.mem.eql(u8, field_name, "url")) {
            url = try reader.string(arena, field_node);
        } else if (std.mem.eql(u8, field_name, "path")) {
            path = try reader.string(arena, field_node);
        } else if (std.mem.eql(u8, field_name, "hash")) {
            raw_hash = try reader.string(arena, field_node);
        } else if (std.mem.eql(u8, field_name, "lazy")) {
            lazy = reader.boolean(field_node) catch return error.InvalidDependency;
        }
    }

    if (url != null and path != null) return error.ConflictingDependencySource;
    if (path != null and raw_hash != null) return error.ConflictingDependencySource;

    if (url) |u| {
        const parsed_hash: ?hash_mod.PackageHash = if (raw_hash) |rh|
            hash_mod.PackageHash.parse(rh) catch return error.InvalidHash
        else
            null;
        return .{
            .name = dep_name,
            .lazy = lazy,
            .source = .{ .remote = .{ .url = u, .hash = parsed_hash } },
        };
    }
    if (path) |p| {
        return .{
            .name = dep_name,
            .lazy = lazy,
            .source = .{ .path = p },
        };
    }
    return error.MissingDependencySource;
}

test "Manifest.parse handles valid fields and rejects conflicts, bad hashes, and duplicates" {
    const gpa = std.testing.allocator;

    const valid_src =
        \\.{
        \\    .name = .demo,
        \\    .version = "0.1.0",
        \\    .minimum_zig_version = "0.17.0",
        \\    .fingerprint = 0xcfdd413952494701,
        \\    .dependencies = .{
        \\        .@"my-dep" = .{
        \\            .hash = "zio-0.20.1-xHbVVI0wLwDgE2dXWDCWH0UfCQYEhnBYHs1Td12oAGeR",
        \\            .url = "https://example.com/v1.tar.gz",
        \\            .lazy = true,
        \\        },
        \\        .local_lib = .{
        \\            .path = "../lib",
        \\        },
        \\    },
        \\    .paths = .{ "build.zig", "src" },
        \\}
    ;

    var m = try Manifest.parse(gpa, valid_src);
    defer m.deinit(gpa);
    try std.testing.expectEqualStrings("demo", m.name);
    try std.testing.expectEqual(@as(usize, 2), m.dependencies.len);
    const d0 = m.findDependency("my-dep").?;
    try std.testing.expect(d0.lazy);
    try std.testing.expectEqualStrings("https://example.com/v1.tar.gz", d0.source.remote.url);
    try std.testing.expectEqualStrings("zio-0.20.1-xHbVVI0wLwDgE2dXWDCWH0UfCQYEhnBYHs1Td12oAGeR", d0.source.remote.hashSlice().?);

    try std.testing.expectError(
        error.ConflictingDependencySource,
        Manifest.parse(gpa, ".{ .name = .bad, .version = \"0.1.0\", .dependencies = .{ .both = .{ .url = \"https://a\", .path = \"../a\" } } }"),
    );
    try std.testing.expectError(
        error.ConflictingDependencySource,
        Manifest.parse(gpa, ".{ .name = .bad, .version = \"0.1.0\", .dependencies = .{ .both = .{ .path = \"../a\", .hash = \"zio-0.20.1-xHbVVI0wLwDgE2dXWDCWH0UfCQYEhnBYHs1Td12oAGeR\" } } }"),
    );
    try std.testing.expectError(
        error.InvalidHash,
        Manifest.parse(gpa, ".{ .name = .bad, .version = \"0.1.0\", .dependencies = .{ .a = .{ .url = \"https://a\", .hash = \"corrupt\" } } }"),
    );
    try std.testing.expectError(
        error.DuplicateDependency,
        Manifest.parse(gpa, ".{ .name = .bad, .version = \"0.1.0\", .dependencies = .{ .a = .{ .path = \"../a\" }, .a = .{ .path = \"../b\" } } }"),
    );
    try std.testing.expectError(
        error.InvalidField,
        Manifest.parse(gpa, ".{ .name = 123, .version = \"0.1.0\" }"),
    );
}

test "editDependency on single-line struct with trailing comma never emits double commas" {
    const gpa = std.testing.allocator;
    const src =
        \\.{
        \\    .name = .app,
        \\    .version = "1.0.0",
        \\    .dependencies = .{
        \\        .http = .{ .url = "https://example.com/v1.tar.gz", },
        \\    },
        \\}
        \\
    ;
    const h = "http-0.2.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const edited = try editDependency(gpa, src, "http", .{ .hash = h, .lazy = true });
    defer gpa.free(edited);

    try std.testing.expect(std.mem.find(u8, edited, ",,") == null);
    var parsed = try Manifest.parse(gpa, edited);
    defer parsed.deinit(gpa);
    const dep = parsed.findDependency("http").?;
    try std.testing.expectEqualStrings(h, dep.source.remote.hashSlice().?);
    try std.testing.expect(dep.lazy);
}

test "ZON editor preserves comments, handles missing trailing commas, source switches, and inline removal" {
    const gpa = std.testing.allocator;

    const no_comma =
        \\.{
        \\    .name = .app,
        \\    .version = "1.0.0",
        \\    .dependencies = .{
        \\        // keep me
        \\        .http = .{
        \\            .url = "https://example.com/v1.tar.gz"
        \\        }
        \\    },
        \\    .paths = .{ "src" },
        \\}
        \\
    ;
    const new_hash = try hash_mod.PackageHash.parse("http-0.2.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    const edited = try editDependency(gpa, no_comma, "http", .{ .hash = new_hash.slice(), .lazy = true });
    defer gpa.free(edited);
    try std.testing.expect(std.mem.find(u8, edited, "// keep me") != null);
    var parsed_nc = try Manifest.parse(gpa, edited);
    defer parsed_nc.deinit(gpa);
    try std.testing.expectEqualStrings(new_hash.slice(), parsed_nc.findDependency("http").?.source.remote.hashSlice().?);

    // Upserting remote with `.hash = null` clears the old `.hash` cleanly.
    const cleared = try upsertDependency(gpa, edited, .{
        .name = "http",
        .source = .{ .remote = .{ .url = "https://example.com/v2.tar.gz", .hash = null } },
    });
    defer gpa.free(cleared);
    var parsed_cl = try Manifest.parse(gpa, cleared);
    defer parsed_cl.deinit(gpa);
    try std.testing.expectEqualStrings("https://example.com/v2.tar.gz", parsed_cl.findDependency("http").?.source.remote.url);
    try std.testing.expect(parsed_cl.findDependency("http").?.source.remote.hash == null);

    // Upserting remote -> path switches source kind cleanly.
    const switched = try upsertDependency(gpa, edited, .{
        .name = "http",
        .source = .{ .path = "../local_http" },
    });
    defer gpa.free(switched);
    var parsed_sw = try Manifest.parse(gpa, switched);
    defer parsed_sw.deinit(gpa);
    try std.testing.expectEqualStrings("../local_http", parsed_sw.findDependency("http").?.source.path);

    // Single-line empty `.dependencies = .{},` expands validly.
    const empty_inline =
        \\.{
        \\    .name = .bare,
        \\    .version = "0.1.0",
        \\    .dependencies = .{},
        \\    .paths = .{ "src" },
        \\}
        \\
    ;
    const inserted = try upsertDependency(gpa, empty_inline, .{
        .name = "test",
        .source = .{ .remote = .{ .url = "https://example.com/t.tar.gz", .hash = new_hash } },
    });
    defer gpa.free(inserted);
    var parsed_ins = try Manifest.parse(gpa, inserted);
    defer parsed_ins.deinit(gpa);
    try std.testing.expectEqualStrings(new_hash.slice(), parsed_ins.findDependency("test").?.source.remote.hashSlice().?);

    // Inline removal of first and last entries keeps valid ZON.
    const single_line_deps =
        \\.{
        \\    .name = .one,
        \\    .version = "0.1.0",
        \\    .dependencies = .{ .a = .{ .path = "../a" }, .b = .{ .path = "../b" } },
        \\}
        \\
    ;
    const after_rm_first = try removeDependency(gpa, single_line_deps, "a");
    defer gpa.free(after_rm_first);
    var parsed_rm1 = try Manifest.parse(gpa, after_rm_first);
    defer parsed_rm1.deinit(gpa);
    try std.testing.expect(parsed_rm1.findDependency("a") == null);
    try std.testing.expectEqualStrings("../b", parsed_rm1.findDependency("b").?.source.path);

    const after_rm_last = try removeDependency(gpa, single_line_deps, "b");
    defer gpa.free(after_rm_last);
    var parsed_rm2 = try Manifest.parse(gpa, after_rm_last);
    defer parsed_rm2.deinit(gpa);
    try std.testing.expect(parsed_rm2.findDependency("b") == null);
    try std.testing.expectEqualStrings("../a", parsed_rm2.findDependency("a").?.source.path);

    // Removing a full-line entry with trailing inline comment leaves no orphan comment.
    const commented_deps =
        \\.{
        \\    .name = .one,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .a = .{ .path = "../a" }, // remove with entry
        \\        .b = .{ .path = "../b" },
        \\    },
        \\}
        \\
    ;
    const after_rm_comment = try removeDependency(gpa, commented_deps, "a");
    defer gpa.free(after_rm_comment);
    try std.testing.expect(std.mem.find(u8, after_rm_comment, "remove with entry") == null);
    var parsed_rmc = try Manifest.parse(gpa, after_rm_comment);
    defer parsed_rmc.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), parsed_rmc.dependencies.len);

    const rig_src =
        \\.{
        \\    // team comment
        \\    .schema = 1,
        \\    .dependencies = .{
        \\        .a = "^1.0.0",
        \\    },
        \\}
        \\
    ;
    const rig_up = try upsertSectionEntry(gpa, rig_src, "patches", "a", "\"patches/a.patch\"");
    defer gpa.free(rig_up);
    try std.testing.expect(std.mem.find(u8, rig_up, "// team comment") != null);
    try std.testing.expect(std.mem.find(u8, rig_up, ".patches =") != null);
}

test "upsertTopLevelField updates and inserts fields preserving comments and unknown Zig fields" {
    const gpa = std.testing.allocator;
    const src =
        \\.{
        \\    // Keep author note
        \\    .name = .demo,
        \\    .version = "0.1.0",
        \\    .future_zig_field = true,
        \\    .paths = .{ "src" },
        \\}
        \\
    ;

    const v2 = try upsertTopLevelField(gpa, src, "version", "\"0.2.0\"");
    defer gpa.free(v2);
    const with_mzv = try upsertTopLevelField(gpa, v2, "minimum_zig_version", "\"0.17.1\"");
    defer gpa.free(with_mzv);
    const paths_lit = try formatZonStringArray(gpa, &.{ "build.zig", "build.zig.zon", "src" }, "    ");
    defer gpa.free(paths_lit);
    const with_paths = try upsertTopLevelField(gpa, with_mzv, "paths", paths_lit);
    defer gpa.free(with_paths);

    try std.testing.expect(std.mem.find(u8, with_paths, "// Keep author note") != null);
    try std.testing.expect(std.mem.find(u8, with_paths, ".future_zig_field = true") != null);

    var man = try Manifest.parse(gpa, with_paths);
    defer man.deinit(gpa);
    try std.testing.expectEqualStrings("0.2.0", man.version_raw);
    try std.testing.expectEqualStrings("0.17.1", man.minimum_zig_version_raw.?);
    try std.testing.expectEqual(@as(usize, 3), man.paths.len);

    const rendered = try renderMinimalBuildZon(
        gpa,
        "fresh",
        "0.1.0",
        .{ .id = 0x11223344, .checksum = std.hash.Crc32.hash("fresh") },
        "0.17.0",
        &.{ "build.zig", "build.zig.zon", "src" },
    );
    defer gpa.free(rendered);
    var man2 = try Manifest.parse(gpa, rendered);
    defer man2.deinit(gpa);
    try std.testing.expectEqualStrings("fresh", man2.name);
    try std.testing.expectEqualStrings("0.1.0", man2.version_raw);
    try std.testing.expectEqualStrings("0.17.0", man2.minimum_zig_version_raw.?);
    try std.testing.expectEqual(@as(usize, 3), man2.paths.len);

    try std.testing.expectError(
        error.InvalidPackageName,
        renderMinimalBuildZon(gpa, "bad-name", "0.1.0", null, null, &.{}),
    );
    try std.testing.expectError(
        error.InvalidPackageName,
        renderMinimalBuildZon(gpa, "const", "0.1.0", null, null, &.{}),
    );
}
