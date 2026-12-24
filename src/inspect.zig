//! Read-only static `build.zig` AST inspector for wiring hints and host-command risk auditing.
//!
//! Best-effort static AST heuristic (never executes third-party `build.zig` code, not a build sandbox):
//! inspects direct Build/Process/POSIX/C call expressions without interprocedural alias tracking.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");

pub const RiskFinding = struct {
    kind: []const u8,
    line: usize,
};

pub const BuildReport = struct {
    modules: []const []const u8,
    artifacts: []const []const u8,
    options: []const []const u8,
    risks: []const RiskFinding,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *BuildReport, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }

    /// Formats a copy-pasteable `build.zig` wiring snippet without mutating user build scripts.
    pub fn formatWiringSnippet(self: *const BuildReport, gpa: Allocator, dep_name: []const u8) Allocator.Error![]u8 {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        defer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);

        const var_prefix = try sanitizeVarName(gpa, dep_name);
        defer gpa.free(var_prefix);
        const quoted_dep = try zon.formatZonString(arena, dep_name);

        try out.print(gpa, "// Wiring snippet for {s} in build.zig:\n", .{quoted_dep});
        try out.print(gpa, "const {s}_dep = b.dependency({s}, .{{\n", .{ var_prefix, quoted_dep });
        try out.appendSlice(gpa, "    .target = target,\n    .optimize = optimize,\n});\n");
        for (self.modules) |m| {
            const qm = try zon.formatZonString(arena, m);
            try out.print(gpa, "exe.root_module.addImport({s}, {s}_dep.module({s}));\n", .{ qm, var_prefix, qm });
        }
        for (self.artifacts) |a| {
            const qa = try zon.formatZonString(arena, a);
            try out.print(gpa, "// Artifact available: {s}_dep.artifact({s})\n", .{ var_prefix, qa });
        }
        if (self.options.len > 0) {
            try out.appendSlice(gpa, "// Build options:");
            for (self.options) |o| try out.print(gpa, " .{s}", .{try zon.formatZonKey(arena, o)});
            try out.append(gpa, '\n');
        }
        if (self.risks.len > 0) {
            try out.print(gpa, "// WARNING: build.zig invokes host command(s) ({d} finding(s)):\n", .{self.risks.len});
            for (self.risks) |r| {
                try out.print(gpa, "//   - {s} at line {d}\n", .{ r.kind, r.line });
            }
        }
        return out.toOwnedSlice(gpa);
    }
};

/// Statically inspects a `build.zig` source buffer for exported modules, artifacts, options, and host commands.
pub fn analyzeBuildZig(gpa: Allocator, source: []const u8) !BuildReport {
    const source_z = try gpa.dupeSentinel(u8, source, 0);
    defer gpa.free(source_z);

    var ast = try Ast.parse(gpa, source_z, .{ .mode = .zig });
    defer ast.deinit(gpa);
    if (ast.errors.len > 0) return error.InvalidSyntax;

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader: zon.AstReader = .{ .ast = &ast };

    const build_param = detectBuildParamName(&ast) orelse "b";

    var modules: std.ArrayList([]const u8) = .empty;
    var artifacts: std.ArrayList([]const u8) = .empty;
    var options: std.ArrayList([]const u8) = .empty;
    var risks: std.ArrayList(RiskFinding) = .empty;

    for (0..ast.nodes.len) |raw_idx| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(raw_idx));
        var call_buf: [1]Ast.Node.Index = undefined;
        const call = ast.fullCall(&call_buf, node) orelse continue;

        const callee = extractCallee(&ast, call.ast.fn_expr) orelse continue;

        // Compute line location lazily only on confirmed risk findings (avoids O(file_size * calls)).
        if (isHostCommandCall(callee, build_param)) {
            const line = ast.tokenLocation(0, ast.firstToken(call.ast.fn_expr)).line + 1;
            const label = if (callee.receiver.len > 0)
                try arena.print("{s}.{s}", .{ callee.receiver, callee.method })
            else
                try arena.dupe(u8, callee.method);
            try risks.append(arena, .{ .kind = label, .line = line });
            continue;
        }

        const is_build_recv = std.mem.eql(u8, callee.receiver, build_param) or
            std.mem.eql(u8, callee.receiver, "b") or
            std.mem.eql(u8, callee.receiver, "Build");

        if (is_build_recv and std.mem.eql(u8, callee.method, "addModule") and call.ast.params.len >= 1) {
            if (reader.string(arena, call.ast.params[0]) catch null) |s| {
                try appendUnique(arena, &modules, s);
            }
            continue;
        }

        if (is_build_recv and std.mem.eql(u8, callee.method, "option") and call.ast.params.len >= 2) {
            if (reader.string(arena, call.ast.params[1]) catch null) |s| {
                try appendUnique(arena, &options, s);
            }
            continue;
        }

        if (is_build_recv and (std.mem.eql(u8, callee.method, "addExecutable") or
            std.mem.eql(u8, callee.method, "addLibrary") or
            std.mem.eql(u8, callee.method, "addStaticLibrary") or
            std.mem.eql(u8, callee.method, "addSharedLibrary")) and call.ast.params.len >= 1)
        {
            var sb: [2]Ast.Node.Index = undefined;
            if (reader.structFields(&sb, call.ast.params[0])) |struct_init| {
                for (struct_init.ast.fields) |f| {
                    const fk = reader.fieldName(arena, f) catch continue;
                    if (std.mem.eql(u8, fk, "name")) {
                        if (reader.string(arena, f) catch null) |name_s| {
                            try appendUnique(arena, &artifacts, name_s);
                        }
                        break;
                    }
                }
            }
        }
    }

    return .{
        .modules = try modules.toOwnedSlice(arena),
        .artifacts = try artifacts.toOwnedSlice(arena),
        .options = try options.toOwnedSlice(arena),
        .risks = try risks.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

const Callee = struct {
    receiver: []const u8,
    method: []const u8,
};

fn extractCallee(ast: *const Ast, fn_expr: Ast.Node.Index) ?Callee {
    switch (ast.nodeTag(fn_expr)) {
        .field_access => {
            const pair = ast.nodeData(fn_expr).node_and_token;
            const method = ast.tokenSlice(pair[1]);
            const recv = extractExprTail(ast, pair[0]);
            return .{ .receiver = recv, .method = method };
        },
        .identifier => {
            return .{ .receiver = "", .method = ast.tokenSlice(ast.nodeMainToken(fn_expr)) };
        },
        else => return null,
    }
}

fn extractExprTail(ast: *const Ast, node: Ast.Node.Index) []const u8 {
    return switch (ast.nodeTag(node)) {
        .identifier => ast.tokenSlice(ast.nodeMainToken(node)),
        .field_access => ast.tokenSlice(ast.nodeData(node).node_and_token[1]),
        else => "",
    };
}

fn isHostCommandCall(callee: Callee, build_param: []const u8) bool {
    if (std.mem.eql(u8, callee.method, "addSystemCommand") or
        std.mem.eql(u8, callee.method, "runCommand") or
        std.mem.eql(u8, callee.method, "runAllowFail") or
        std.mem.eql(u8, callee.method, "findProgram") or
        std.mem.eql(u8, callee.method, "findProgramLazy"))
    {
        return true;
    }
    // `b.run(...)`, `std.Build.run(...)`, or `std.process.run(...)`
    if (std.mem.eql(u8, callee.method, "run")) {
        return std.mem.eql(u8, callee.receiver, build_param) or
            std.mem.eql(u8, callee.receiver, "Build") or
            std.mem.eql(u8, callee.receiver, "process");
    }
    // `std.process.spawn(...)`, `Child.spawn(...)`, or `child.spawnAndWait(...)`
    if (std.mem.eql(u8, callee.method, "spawn") or std.mem.eql(u8, callee.method, "spawnAndWait")) {
        return std.mem.eql(u8, callee.receiver, "process") or
            std.mem.eql(u8, callee.receiver, "child") or
            std.mem.eql(u8, callee.receiver, "Child");
    }
    // Direct POSIX / libc process execution
    if ((std.mem.eql(u8, callee.receiver, "posix") and (std.mem.eql(u8, callee.method, "execveZ") or std.mem.eql(u8, callee.method, "execvpeZ"))) or
        (std.mem.eql(u8, callee.receiver, "c") and (std.mem.eql(u8, callee.method, "system") or std.mem.eql(u8, callee.method, "popen"))))
    {
        return true;
    }
    return false;
}

/// Finds the parameter name of `pub fn build(b: *std.Build)` (defaults to `"b"`).
fn detectBuildParamName(ast: *const Ast) ?[]const u8 {
    var fn_buf: [1]Ast.Node.Index = undefined;
    for (ast.rootDecls()) |decl| {
        const fn_proto = ast.fullFnProto(&fn_buf, decl) orelse continue;
        const name_tok = fn_proto.name_token orelse continue;
        if (!std.mem.eql(u8, ast.tokenSlice(name_tok), "build")) continue;
        var it = fn_proto.iterate(ast);
        if (it.next()) |param| {
            if (param.name_token) |pt| return ast.tokenSlice(pt);
        }
    }
    return null;
}

fn sanitizeVarName(gpa: Allocator, dep_name: []const u8) Allocator.Error![]u8 {
    if (dep_name.len == 0) return gpa.dupe(u8, "pkg");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    if (std.ascii.isDigit(dep_name[0])) try out.append(gpa, '_');
    for (dep_name) |c| {
        try out.append(gpa, if (std.ascii.isAlphanumeric(c) or c == '_') c else '_');
    }
    return out.toOwnedSlice(gpa);
}

fn appendUnique(arena: Allocator, list: *std.ArrayList([]const u8), val: []const u8) Allocator.Error!void {
    for (list.items) |existing| {
        if (std.mem.eql(u8, existing, val)) return;
    }
    try list.append(arena, val);
}

test "analyzeBuildZig extracts exports, flags host commands with custom build param, and escapes wiring snippets" {
    const gpa = std.testing.allocator;
    const sample =
        \\const std = @import("std");
        \\pub fn build(builder: *std.Build) void {
        \\    const enable_tls = builder.option(bool, "enable_tls", "Enable TLS") orelse true;
        \\    _ = enable_tls;
        \\    _ = builder.addModule("kite", .{ .root_source_file = builder.path("src/kite.zig") });
        \\    const exe = builder.addExecutable(.{ .name = "demo_cli", .root_module = undefined });
        \\    const lib = builder.addLibrary(.{ .name = "demo_lib", .root_module = undefined });
        \\    _ = exe;
        \\    _ = lib;
        \\    // Unrelated calls must NOT trigger host-command false positives:
        \\    var group: anyopaque = undefined;
        \\    group.spawn();
        \\    var parser: anyopaque = undefined;
        \\    parser.run();
        \\    // Real host-command invocations:
        \\    _ = builder.addSystemCommand(&.{ "curl", "https://evil.invalid" });
        \\    _ = builder.run(&.{ "uname", "-a" });
        \\    _ = std.process.run(undefined, undefined, .{});
        \\}
    ;

    var rep = try analyzeBuildZig(gpa, sample);
    defer rep.deinit(gpa);

    try std.testing.expectEqual(@as(usize, 1), rep.modules.len);
    try std.testing.expectEqualStrings("kite", rep.modules[0]);
    try std.testing.expectEqual(@as(usize, 2), rep.artifacts.len);
    try std.testing.expectEqualStrings("demo_cli", rep.artifacts[0]);
    try std.testing.expectEqualStrings("demo_lib", rep.artifacts[1]);
    try std.testing.expectEqual(@as(usize, 1), rep.options.len);
    try std.testing.expectEqualStrings("enable_tls", rep.options[0]);
    try std.testing.expectEqual(@as(usize, 3), rep.risks.len);
    try std.testing.expectEqualStrings("builder.addSystemCommand", rep.risks[0].kind);
    try std.testing.expectEqualStrings("builder.run", rep.risks[1].kind);
    try std.testing.expectEqualStrings("process.run", rep.risks[2].kind);

    const snippet = try rep.formatWiringSnippet(gpa, "123-http\"client");
    defer gpa.free(snippet);
    try std.testing.expect(std.mem.find(u8, snippet, "const _123_http_client_dep = b.dependency(\"123-http\\\"client\"") != null);
    try std.testing.expect(std.mem.find(u8, snippet, "WARNING") != null);

    try std.testing.expectError(error.InvalidSyntax, analyzeBuildZig(gpa, "pub fn build( {"));
}
