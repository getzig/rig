//! `rig` CLI entrypoint — thin shell for argument parsing, root discovery,
//! auth loading, stdio rendering, and exit-code mapping.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zio = @import("zio");
const rig = @import("rig");

pub const std_options_debug_io = zio.debug_io;

const Command = enum {
    tree,
    why,
    outdated,
    update,
    vendor,
    prune,
    verify,
    init,
    add,
    remove,
    sync,
    patch,
    patch_commit,
    build,
    zig,
    toolchain,
    search,
    inspect,
    audit,
    sbom,
    index_gen,

    fn needsTargetZig(self: Command) bool {
        return switch (self) {
            .sync, .outdated, .update, .add, .remove => true,
            else => false,
        };
    }

    fn needsAuthStore(self: Command) bool {
        return switch (self) {
            .outdated, .update, .vendor, .add, .remove, .sync, .search => true,
            else => false,
        };
    }
};

const FetcherSession = struct {
    rt: ?*zio.Runtime = null,
    fetcher: ?rig.fetch.Fetcher = null,

    fn init(gpa: Allocator, env: *const std.process.Environ.Map) !FetcherSession {
        const rt = try zio.Runtime.init(gpa, .{});
        errdefer rt.deinit();
        const fetcher = try rig.fetch.Fetcher.init(gpa, rt, env);
        return .{ .rt = rt, .fetcher = fetcher };
    }

    fn deinit(self: *FetcherSession) void {
        if (self.fetcher) |*f| f.deinit();
        if (self.rt) |rt| rt.deinit();
        self.* = undefined;
    }
};

const command_map = std.StaticStringMap(Command).initComptime(.{
    .{ "tree", .tree },
    .{ "why", .why },
    .{ "outdated", .outdated },
    .{ "update", .update },
    .{ "vendor", .vendor },
    .{ "prune", .prune },
    .{ "verify", .verify },
    .{ "init", .init },
    .{ "add", .add },
    .{ "remove", .remove },
    .{ "sync", .sync },
    .{ "patch", .patch },
    .{ "patch-commit", .patch_commit },
    .{ "build", .build },
    .{ "zig", .zig },
    .{ "toolchain", .toolchain },
    .{ "search", .search },
    .{ "inspect", .inspect },
    .{ "audit", .audit },
    .{ "sbom", .sbom },
    .{ "index-gen", .index_gen },
});

pub fn main(init: std.process.Init) u8 {
    return runMain(init) catch |err| {
        const exit_code: u8 = switch (err) {
            error.UnknownCommand,
            error.MissingArgument,
            error.InvalidArgument,
            error.InvalidSpec,
            error.InvalidFormat,
            error.InvalidZigVersionSpec,
            => 2,
            else => 1,
        };
        const msg = std.fmt.allocPrint(init.gpa, "error: {s}\n", .{friendlyErrorMessage(err)}) catch null;
        defer if (msg) |m| init.gpa.free(m);
        if (msg) |m| writeErr(init.io, m) catch {};
        return exit_code;
    };
}

fn runMain(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const raw_args = try init.minimal.args.toSlice(init.arena.allocator());

    var cwd_override: ?[]const u8 = null;
    var arg_idx: usize = 1;
    while (arg_idx < raw_args.len) : (arg_idx += 1) {
        if (std.mem.eql(u8, raw_args[arg_idx], "-C") or std.mem.eql(u8, raw_args[arg_idx], "--cwd")) {
            if (arg_idx + 1 >= raw_args.len) return error.MissingArgument;
            arg_idx += 1;
            cwd_override = raw_args[arg_idx];
        } else {
            break;
        }
    }

    if (arg_idx >= raw_args.len or isHelpFlag(raw_args[arg_idx])) {
        try printHelp(io);
        return 0;
    }

    const cmd_str = raw_args[arg_idx];
    const sub_args = raw_args[arg_idx + 1 ..];

    if (std.mem.eql(u8, cmd_str, "--version") or std.mem.eql(u8, cmd_str, "version")) {
        if (sub_args.len > 0) return error.InvalidArgument;
        try writeOut(io, "rig " ++ rig.version ++ "\n");
        return 0;
    }

    const cmd = command_map.get(cmd_str) orelse return error.UnknownCommand;

    // Per-subcommand `--help` anywhere in args (except `build` and `zig`, which forward flags verbatim).
    if (cmd != .build and cmd != .zig and hasHelpFlag(sub_args)) {
        try printCommandHelp(io, cmd);
        return 0;
    }

    var opened_dir: ?Io.Dir = null;
    defer if (opened_dir) |*d| d.close(io);

    const proj_dir: Io.Dir = blk: {
        if (cwd_override) |p| {
            opened_dir = try Io.Dir.cwd().openDir(io, p, .{ .iterate = true });
            break :blk opened_dir.?;
        }
        if (try rig.ops.findProjectRootPath(gpa, io, Io.Dir.cwd())) |root_abs| {
            defer gpa.free(root_abs);
            opened_dir = try Io.Dir.cwd().openDir(io, root_abs, .{ .iterate = true });
            break :blk opened_dir.?;
        }
        break :blk Io.Dir.cwd();
    };

    // User-supplied relative paths resolve against the caller's shell CWD unless `-C/--cwd` was explicitly given.
    const user_path_dir: Io.Dir = if (cwd_override != null) proj_dir else Io.Dir.cwd();

    const gcache = try rig.store.discoverGlobalCacheDir(gpa, init.environ_map);
    defer if (gcache) |g| gpa.free(g);

    var auth_store_opt: ?rig.auth.AuthStore = if (cmd.needsAuthStore())
        try rig.auth.AuthStore.loadDefault(gpa, io, init.environ_map)
    else
        null;
    defer if (auth_store_opt) |*s| s.deinit(gpa);

    const target_zig = if (cmd.needsTargetZig())
        rig.toolchain.detectTargetZigVersion(gpa, init.arena.allocator(), io, proj_dir, init.environ_map, builtin.zig_version)
    else
        builtin.zig_version;
    var ctx: rig.ops.ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = proj_dir,
        .global_cache_dir = gcache,
        .env = init.environ_map,
        .auth_store = if (auth_store_opt) |*s| s else null,
        .target_zig = target_zig,
    };

    switch (cmd) {
        .tree => try cmdTree(&ctx, sub_args),
        .why => try cmdWhy(&ctx, sub_args),
        .outdated => try cmdOutdated(&ctx, init.environ_map, sub_args),
        .update => try cmdUpdate(&ctx, init.environ_map, sub_args),
        .vendor => try cmdVendor(&ctx, init.environ_map, sub_args),
        .prune => try cmdPrune(&ctx, sub_args),
        .verify => try cmdVerify(&ctx, sub_args),
        .init => try cmdInit(&ctx, sub_args),
        .add => try cmdAdd(&ctx, init.environ_map, sub_args),
        .remove => try cmdRemove(&ctx, init.environ_map, sub_args),
        .sync => try cmdSync(&ctx, init.environ_map, sub_args),
        .patch => try cmdPatch(&ctx, sub_args),
        .patch_commit => try cmdPatchCommit(&ctx, sub_args),
        .build => return try cmdBuild(&ctx, init.environ_map, sub_args),
        .zig => return try cmdZig(&ctx, init.environ_map, cwd_override, sub_args),
        .toolchain => try cmdToolchain(&ctx, init.environ_map, sub_args),
        .search => try cmdSearch(&ctx, init.environ_map, sub_args),
        .inspect => try cmdInspect(&ctx, user_path_dir, sub_args),
        .audit => try cmdAudit(&ctx, user_path_dir, sub_args),
        .sbom => try cmdSbom(&ctx, sub_args),
        .index_gen => try cmdIndexGen(&ctx, user_path_dir, sub_args),
    }
    return 0;
}

fn isHelpFlag(arg: []const u8) bool {
    return std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h");
}

fn hasHelpFlag(args: []const []const u8) bool {
    for (args) |a| if (isHelpFlag(a)) return true;
    return false;
}

fn printHelp(io: Io) !void {
    try writeOut(io,
        \\rig — Zig-native package manager companion for Zig 0.17+
        \\
        \\Global Options:
        \\  -C, --cwd <dir>                       Run as if started in <dir> (default: auto-discover root)
        \\
        \\Dependency Inspection & Maintenance:
        \\  tree [--json]                         Display dependency graph & fingerprint conflicts
        \\  why <pkg> [--json]                    Show dependency chains introducing <pkg>
        \\  outdated                              Probe index / GitHub / Codeberg / GitLab / Git for updates
        \\  update [pkg]                          Upgrade dependencies (respects rig.zon & zig_version)
        \\  vendor [--out dir] [--include-lazy] [--offline] [--standalone]
        \\                                        Materialize zig-pkg/ for `zig build --system`
        \\  prune [--prune-lazy] [--dry-run]      Remove orphan <hash> dirs across project/workspace
        \\  verify                                Re-hash all zig-pkg/<hash>/ dirs to verify integrity
        \\
        \\Declarative Manifest, Solver & Patching:
        \\  init [--force]                        Generate rig.zon from build.zig.zon
        \\  add <spec> [--dev] [--lazy] [--path p] [--git u [--tag t|--rev r|--branch b|--version range]]
        \\             [--registry r] [--fingerprint 0x..]
        \\                                        Add dependency, sync & print build.zig wiring snippet
        \\  remove <name>                         Remove dependency, patch entry, fork & refresh lockfile
        \\  sync [--upgrade [pkg]] [--locked] [--frozen] [--offline] [--mvs]
        \\                                        Solve constraints, materialize forks & write rig.lock.zon
        \\  patch <pkg>                           Check out <pkg> into .zig-cache/rig/forks/<pkg>
        \\  patch-commit <pkg>                    Generate patches/<pkg>.patch & register in rig.zon
        \\  build [zig-build-args...]             Run `zig build` with inherited TTY & automatic `--fork=`
        \\  zig [+<spec>] [zig-args...]           Resolve matching Zig version & execute `zig` verbatim
        \\  toolchain list                        List local Zig toolchains & active selection
        \\
        \\Index, Auditing & Supply Chain:
        \\  search [query]                        Search configured sparse index catalogs
        \\  inspect [path/to/build.zig]           Statically inspect exports & host-command risks
        \\  audit [--osv file] [--allow-license L] [--check-build-zig]
        \\                                        Audit lockfile (OSV 1.x, yanked, SPDX licenses, patches)
        \\  sbom [--format spdx|cyclonedx]        Export full-DAG SPDX 2.3 or CycloneDX 1.5 JSON SBOM
        \\  index-gen --url <archive-url> [--dir d] [--desc s] [--license l]
        \\                                        Emit a Sparse Index ZON shard for a local package
        \\
    );
}

fn printCommandHelp(io: Io, cmd: Command) !void {
    const text: []const u8 = switch (cmd) {
        .tree => "Usage: rig tree [--json]\n",
        .why => "Usage: rig why <pkg> [--json]\n",
        .outdated => "Usage: rig outdated\n",
        .update => "Usage: rig update [pkg]\n",
        .vendor => "Usage: rig vendor [--out dir] [--include-lazy] [--offline] [--standalone]\n",
        .prune => "Usage: rig prune [--prune-lazy] [--dry-run]\n",
        .verify => "Usage: rig verify\n",
        .init => "Usage: rig init [--force]\n",
        .add => "Usage: rig add <name[=range|url]|name@range> [--dev] [--lazy] [--path p] [--git url [--tag t|--rev r|--branch b|--version range]] [--registry r] [--fingerprint 0x..]\n",
        .remove => "Usage: rig remove <name>\n",
        .sync => "Usage: rig sync [--upgrade [pkg]] [--locked] [--frozen] [--offline] [--mvs]\n",
        .patch => "Usage: rig patch <pkg>\n",
        .patch_commit => "Usage: rig patch-commit <pkg>\n",
        .build => "Usage: rig build [zig-build-args...]\n",
        .zig => "Usage: rig zig [+<spec>] [zig-args...]\n",
        .toolchain => "Usage: rig toolchain list\n",
        .search => "Usage: rig search [query]\n",
        .inspect => "Usage: rig inspect [path/to/build.zig]\n",
        .audit => "Usage: rig audit [--osv path.json] [--allow-license MIT,Apache-2.0] [--check-build-zig]\n",
        .sbom => "Usage: rig sbom [--format spdx|cyclonedx]\n",
        .index_gen => "Usage: rig index-gen --url <archive-url> [--dir d] [--desc s] [--license l]\n",
    };
    try writeOut(io, text);
}

fn cmdTree(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    var as_json = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--json")) as_json = true else return error.InvalidArgument;
    }

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
    var store = ctx.makeStore(if (rm_opt) |rm| rm.vendor.dir else "zig-pkg");
    var g = try store.loadGraph("build.zig.zon");
    defer g.deinit(ctx.gpa);

    const rendered = if (as_json) try g.formatJson(ctx.gpa) else try g.formatTree(ctx.gpa);
    defer ctx.gpa.free(rendered);
    try writeOut(ctx.io, rendered);
}

fn cmdWhy(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    var target_opt: ?[]const u8 = null;
    var as_json = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--json")) {
            as_json = true;
        } else if (std.mem.startsWith(u8, a, "-")) {
            return error.InvalidArgument;
        } else if (target_opt == null) {
            target_opt = a;
        } else {
            return error.InvalidArgument;
        }
    }
    const target = target_opt orelse return error.MissingArgument;

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
    var store = ctx.makeStore(if (rm_opt) |rm| rm.vendor.dir else "zig-pkg");
    var g = try store.loadGraph("build.zig.zon");
    defer g.deinit(ctx.gpa);

    const paths = try g.why(ctx.gpa, target);
    defer {
        for (paths) |p| ctx.gpa.free(p.nodes);
        ctx.gpa.free(paths);
    }

    if (as_json) {
        var aw: std.Io.Writer.Allocating = .init(ctx.gpa);
        defer aw.deinit();
        var jw: std.json.Stringify = .{
            .writer = &aw.writer,
            .options = .{ .whitespace = .indent_2 },
        };
        try jw.beginArray();
        for (paths) |p| {
            try jw.beginObject();
            try jw.objectField("chain");
            try jw.beginArray();
            for (p.nodes) |idx| {
                const label = try ctx.gpa.print("{s}@{s}", .{ g.nodes[idx].name, g.nodes[idx].version });
                defer ctx.gpa.free(label);
                try jw.write(label);
            }
            if (p.unresolved_edge) |ue| {
                const label = try ctx.gpa.print("{s} (unresolved)", .{ue});
                defer ctx.gpa.free(label);
                try jw.write(label);
            }
            try jw.endArray();
            try jw.objectField("lazy");
            try jw.write(p.any_lazy);
            try jw.endObject();
        }
        try jw.endArray();
        try aw.writer.writeByte('\n');
        try writeOut(ctx.io, aw.written());
        return;
    }

    if (paths.len == 0) {
        const msg = try ctx.gpa.print("'{s}' is not referenced in the dependency graph.\n", .{target});
        defer ctx.gpa.free(msg);
        try writeOut(ctx.io, msg);
        return;
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(ctx.gpa);
    for (paths) |p| {
        for (p.nodes, 0..) |idx, step| {
            if (step > 0) try out.appendSlice(ctx.gpa, " -> ");
            const n = g.nodes[idx];
            try out.print(ctx.gpa, "{s}@{s}", .{ n.name, n.version });
        }
        if (p.unresolved_edge) |ue| try out.print(ctx.gpa, " -> {s} (missing)", .{ue});
        if (p.any_lazy) try out.appendSlice(ctx.gpa, " [lazy]");
        try out.append(ctx.gpa, '\n');
    }
    try writeOut(ctx.io, out.items);
}

fn cmdOutdated(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len > 0) return error.InvalidArgument;

    var session = try FetcherSession.init(ctx.gpa, env);
    defer session.deinit();
    ctx.fetcher = &session.fetcher.?;

    const entries = try rig.ops.checkOutdated(ctx);
    defer rig.ops.freeOutdatedEntries(ctx.gpa, entries);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(ctx.gpa);
    for (entries) |e| {
        switch (e.status) {
            .up_to_date => try out.print(ctx.gpa, "{s}: current={s} latest={s} (up-to-date)\n", .{ e.name, e.current, e.latest.? }),
            .update_available => try out.print(ctx.gpa, "{s}: current={s} latest={s} (update available)\n", .{ e.name, e.current, e.latest.? }),
            .no_tags => try out.print(ctx.gpa, "{s}: {s} (no semver tags found)\n", .{ e.name, e.current }),
            .unsupported => try out.print(ctx.gpa, "{s}: unsupported upstream URL ({s})\n", .{ e.name, e.detail orelse "" }),
            .probe_failed => try out.print(ctx.gpa, "{s}: probe failed ({s})\n", .{ e.name, e.detail orelse "unknown" }),
        }
    }
    try writeOut(ctx.io, out.items);
}

fn cmdUpdate(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len > 1) return error.InvalidArgument;
    if (args.len == 1 and std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;
    const target_pkg: ?[]const u8 = if (args.len == 1) args[0] else null;

    var session = try FetcherSession.init(ctx.gpa, env);
    defer session.deinit();
    ctx.fetcher = &session.fetcher.?;

    var res = try rig.ops.update(ctx, target_pkg);
    defer res.deinit(ctx.gpa);
    if (res.conflict_explanation) |expl| {
        try writeErr(ctx.io, expl);
        return error.UnsatisfiableDependencies;
    }

    for (res.entries) |u| {
        const msg = try ctx.gpa.print("updated {s} -> {s} ({s})\n", .{ u.name, u.tag, u.hash });
        defer ctx.gpa.free(msg);
        try writeOut(ctx.io, msg);
    }
    if (res.entries.len == 0) {
        try writeOut(ctx.io, "already up-to-date.\n");
    }
}

pub fn parseVendorArgs(args: []const []const u8) !rig.ops.ProjectVendorOptions {
    var opts: rig.ops.ProjectVendorOptions = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--out")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            opts.out_dir_override = args[i];
        } else if (std.mem.eql(u8, args[i], "--include-lazy")) {
            opts.include_lazy = true;
        } else if (std.mem.eql(u8, args[i], "--offline")) {
            opts.offline = true;
        } else if (std.mem.eql(u8, args[i], "--standalone")) {
            opts.standalone = true;
        } else {
            return error.InvalidArgument;
        }
    }
    return opts;
}

fn cmdVendor(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    const opts = try parseVendorArgs(args);

    var session: FetcherSession = .{};
    defer session.deinit();
    if (!opts.offline) {
        session = try FetcherSession.init(ctx.gpa, env);
        ctx.fetcher = &session.fetcher.?;
    }

    var summary = try rig.ops.vendorProject(ctx, opts);
    defer summary.deinit(ctx.gpa);

    const msg = if (summary.standalone)
        try ctx.gpa.print("materialized {d} standalone package(s) into {s}/ (remapped manifest at {s}/build.zig.zon.standalone)\n", .{
            summary.count, summary.out_dir, summary.out_dir,
        })
    else
        try ctx.gpa.print("vendored {d} new package(s) into {s}/ (ready for `zig build --system {s}`)\n", .{
            summary.count, summary.out_dir, summary.out_dir,
        });
    defer ctx.gpa.free(msg);
    try writeOut(ctx.io, msg);
}

fn cmdPrune(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    var include_lazy = true;
    var dry_run = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--prune-lazy")) {
            include_lazy = false;
        } else if (std.mem.eql(u8, a, "--dry-run")) {
            dry_run = true;
        } else {
            return error.InvalidArgument;
        }
    }

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
    var store = ctx.makeStore(if (rm_opt) |rm| rm.vendor.dir else "zig-pkg");

    var report = blk: {
        if (rm_opt) |*rm| {
            if (rm.workspace.members.len > 0) {
                var ws = try rig.workspace.Workspace.discover(ctx.gpa, ctx.io, ctx.project_dir, rm);
                defer ws.deinit(ctx.gpa);
                const mpaths = try ws.allManifestPaths(ctx.gpa, ctx.io, ctx.project_dir);
                defer {
                    for (mpaths) |p| ctx.gpa.free(p);
                    ctx.gpa.free(mpaths);
                }
                break :blk try store.pruneWithRoots(mpaths, include_lazy, dry_run);
            }
        }
        break :blk try store.prune(include_lazy, dry_run);
    };
    defer report.deinit(ctx.gpa);

    for (report.removed) |r| {
        const line = try ctx.gpa.print("{s} {s}\n", .{ if (dry_run) "would remove" else "removed", r });
        defer ctx.gpa.free(line);
        try writeOut(ctx.io, line);
    }
    const summary = try ctx.gpa.print("prune complete: {d} removed, {d} kept\n", .{ report.removed.len, report.kept });
    defer ctx.gpa.free(summary);
    try writeOut(ctx.io, summary);
}

fn cmdVerify(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    if (args.len > 0) return error.InvalidArgument;

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
    var store = ctx.makeStore(if (rm_opt) |rm| rm.vendor.dir else "zig-pkg");

    var rep = try store.verify();
    defer rep.deinit(ctx.gpa);

    for (rep.failures) |f| {
        const line = try ctx.gpa.print("FAIL {s}: {s}\n", .{ f.expected_hash, f.reason });
        defer ctx.gpa.free(line);
        try writeErr(ctx.io, line);
    }
    const summary = try ctx.gpa.print("verified {d} package(s), {d} failure(s)\n", .{ rep.verified, rep.failures.len });
    defer ctx.gpa.free(summary);
    try writeOut(ctx.io, summary);
    if (rep.failures.len > 0) return error.HashMismatch;
}

fn cmdInit(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    var force = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--force")) force = true else return error.InvalidArgument;
    }
    try rig.ops.initManifest(ctx, force);
    try writeOut(ctx.io, "created rig.zon from build.zig.zon\n");
}

pub fn parseAddArgs(args: []const []const u8) !rig.ops.AddRequest {
    var spec_opt: ?[]const u8 = null;
    var lazy = false;
    var dev = false;
    var path_opt: ?[]const u8 = null;
    var git_opt: ?[]const u8 = null;
    var git_tag: ?[]const u8 = null;
    var git_rev: ?[]const u8 = null;
    var git_branch: ?[]const u8 = null;
    var git_version: ?[]const u8 = null;
    var reg_name: []const u8 = "default";
    var reg_explicit = false;
    var fp_opt: ?rig.hash.Fingerprint = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--lazy")) {
            lazy = true;
        } else if (std.mem.eql(u8, arg, "--dev")) {
            dev = true;
        } else if (std.mem.eql(u8, arg, "--path")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--git")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            git_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--tag")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            git_tag = args[i];
        } else if (std.mem.eql(u8, arg, "--rev")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            git_rev = args[i];
        } else if (std.mem.eql(u8, arg, "--branch")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            git_branch = args[i];
        } else if (std.mem.eql(u8, arg, "--version")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            git_version = args[i];
        } else if (std.mem.eql(u8, arg, "--registry")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            reg_name = args[i];
            reg_explicit = true;
        } else if (std.mem.eql(u8, arg, "--fingerprint")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            const raw = std.fmt.parseInt(u64, args[i], 0) catch return error.InvalidArgument;
            fp_opt = rig.hash.Fingerprint.fromInt(raw);
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.InvalidArgument;
        } else if (spec_opt == null) {
            spec_opt = arg;
        } else {
            return error.InvalidArgument;
        }
    }

    const spec = spec_opt orelse return error.MissingArgument;
    if (path_opt != null and git_opt != null) return error.InvalidArgument;

    const git_sel_count: u8 = @as(u8, @intFromBool(git_tag != null)) +
        @as(u8, @intFromBool(git_rev != null)) +
        @as(u8, @intFromBool(git_branch != null)) +
        @as(u8, @intFromBool(git_version != null));
    if (git_sel_count > 1) return error.InvalidArgument;

    const git_ref: rig.manifest.GitRef = if (git_tag) |t|
        .{ .tag = t }
    else if (git_rev) |r|
        .{ .rev = r }
    else if (git_branch) |b|
        .{ .branch = b }
    else if (git_version) |v|
        .{ .version = v }
    else
        .default;

    var dep_name: []const u8 = spec;
    var source: rig.manifest.DepSpec.Source = undefined;

    if (path_opt) |p| {
        if (git_sel_count > 0 or reg_explicit) return error.InvalidArgument;
        source = .{ .path = p };
    } else if (git_opt) |g| {
        if (reg_explicit) return error.InvalidArgument;
        if (git_sel_count > 0 and std.mem.findScalar(u8, g, '#') != null) return error.InvalidArgument;
        source = .{ .git = .{ .url = g, .ref = git_ref } };
    } else if (std.mem.findScalar(u8, spec, '=')) |eq| {
        dep_name = spec[0..eq];
        const val = spec[eq + 1 ..];
        if (dep_name.len == 0 or val.len == 0) return error.InvalidSpec;
        if (std.mem.startsWith(u8, val, "http://") or std.mem.startsWith(u8, val, "https://")) {
            if (git_sel_count > 0 or reg_explicit) return error.InvalidArgument;
            source = .{ .url = val };
        } else if (std.mem.startsWith(u8, val, "git+")) {
            if (reg_explicit) return error.InvalidArgument;
            const git_url = val[4..];
            if (git_url.len == 0) return error.InvalidSpec;
            if (git_sel_count > 0 and std.mem.findScalar(u8, git_url, '#') != null) return error.InvalidArgument;
            source = .{ .git = .{ .url = git_url, .ref = git_ref } };
        } else {
            if (git_sel_count > 0) return error.InvalidArgument;
            source = .{ .registry = .{ .registry = reg_name, .version = val } };
        }
    } else if (std.mem.findScalar(u8, spec, '@')) |at| {
        if (git_sel_count > 0) return error.InvalidArgument;
        dep_name = spec[0..at];
        const val = spec[at + 1 ..];
        if (dep_name.len == 0 or val.len == 0) return error.InvalidSpec;
        source = .{ .registry = .{ .registry = reg_name, .version = val } };
    } else {
        if (git_sel_count > 0) return error.InvalidArgument;
        source = .{ .registry = .{ .registry = reg_name, .version = "*" } };
    }

    return .{
        .name = dep_name,
        .lazy = lazy,
        .dev = dev,
        .fingerprint = fp_opt,
        .source = source,
    };
}

fn cmdAdd(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    const req = try parseAddArgs(args);

    // Avoid initializing HTTP runtime for offline-only local `--path` edits when `rig.zon` is absent.
    const has_rig = if (ctx.project_dir.openFile(ctx.io, "rig.zon", .{})) |f| blk: {
        f.close(ctx.io);
        break :blk true;
    } else |_| false;

    var session: FetcherSession = .{};
    defer session.deinit();
    if (has_rig or req.source != .path) {
        session = try FetcherSession.init(ctx.gpa, env);
        ctx.fetcher = &session.fetcher.?;
    }

    var res = try rig.ops.addDependency(ctx, req);
    defer res.deinit(ctx.gpa);
    if (res.conflict_explanation) |expl| {
        try writeErr(ctx.io, expl);
        return error.UnsatisfiableDependencies;
    }
    if (res.wiring_snippet) |snippet| {
        try writeOut(ctx.io, snippet);
    }
}

fn cmdRemove(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len < 1) return error.MissingArgument;
    if (args.len > 1 or std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;

    var session: FetcherSession = .{};
    defer session.deinit();

    // Initialize fetcher if `rig.lock.zon` exists so `sync()` can refresh remaining dependencies online.
    if (ctx.project_dir.openFile(ctx.io, "rig.lock.zon", .{})) |f| {
        f.close(ctx.io);
        session = try FetcherSession.init(ctx.gpa, env);
        ctx.fetcher = &session.fetcher.?;
    } else |_| {}

    var res = try rig.ops.removeDependency(ctx, args[0]);
    defer res.deinit(ctx.gpa);
    if (res.conflict_explanation) |expl| {
        try writeErr(ctx.io, expl);
        return error.UnsatisfiableDependencies;
    }
    const msg = try ctx.gpa.print("removed '{s}'\n", .{args[0]});
    defer ctx.gpa.free(msg);
    try writeOut(ctx.io, msg);
}

pub fn parseSyncArgs(args: []const []const u8) !rig.ops.SyncOptions {
    var opts: rig.ops.SyncOptions = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--upgrade")) {
            opts.upgrade = true;
            if (i + 1 < args.len and !std.mem.startsWith(u8, args[i + 1], "-")) {
                i += 1;
                opts.upgrade_pkg = args[i];
            }
        } else if (std.mem.eql(u8, args[i], "--locked")) {
            opts.locked = true;
        } else if (std.mem.eql(u8, args[i], "--frozen")) {
            opts.frozen = true;
        } else if (std.mem.eql(u8, args[i], "--offline")) {
            opts.offline = true;
        } else if (std.mem.eql(u8, args[i], "--mvs")) {
            opts.mvs = true;
        } else {
            return error.InvalidArgument;
        }
    }
    if (opts.upgrade and (opts.locked or opts.frozen)) return error.InvalidArgument;
    return opts;
}

fn cmdSync(ctx: *rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    const opts = try parseSyncArgs(args);

    var session: FetcherSession = .{};
    defer session.deinit();
    if (!opts.offline) {
        session = try FetcherSession.init(ctx.gpa, env);
        ctx.fetcher = &session.fetcher.?;
    }

    var res = try rig.ops.sync(ctx, opts);
    defer res.deinit(ctx.gpa);
    if (res.conflict_explanation) |expl| {
        try writeErr(ctx.io, expl);
        return error.UnsatisfiableDependencies;
    }

    const msg = try ctx.gpa.print("synced {d} package(s) into rig.lock.zon (conflicts: {d}, forks: {d})\n", .{
        res.package_count, res.conflict_count, res.fork_count,
    });
    defer ctx.gpa.free(msg);
    try writeOut(ctx.io, msg);
}

fn cmdPatch(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    if (args.len < 1) return error.MissingArgument;
    if (args.len > 1 or std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;
    const pkg_name = args[0];

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
    const vendor_dir = if (rm_opt) |rm| rm.vendor.dir else "zig-pkg";

    const pkg_hash = (try rig.ops.findPackageHashInProject(ctx, pkg_name, vendor_dir)) orelse return error.DependencyNotFound;
    defer ctx.gpa.free(pkg_hash);

    const fork_rel = try rig.patch.checkoutFork(ctx.gpa, ctx.io, ctx.project_dir, vendor_dir, pkg_hash, pkg_name, null);
    defer ctx.gpa.free(fork_rel);

    const msg = try ctx.gpa.print("checked out editable fork at {s}\nEdit files there, then run: rig patch-commit {s}\n", .{
        fork_rel, pkg_name,
    });
    defer ctx.gpa.free(msg);
    try writeOut(ctx.io, msg);
}

fn cmdPatchCommit(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    if (args.len < 1) return error.MissingArgument;
    if (args.len > 1 or std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;
    const pkg_name = args[0];

    if (try rig.ops.patchCommit(ctx, pkg_name)) |res| {
        defer ctx.gpa.free(res.path);
        const msg = try ctx.gpa.print("wrote {s} (sha256: {s})\n", .{ res.path, &res.sha256 });
        defer ctx.gpa.free(msg);
        try writeOut(ctx.io, msg);
    } else {
        try writeOut(ctx.io, "no changes detected in fork.\n");
    }
}

/// Resolves the matching Zig compiler via local cache/PATH, falling back to a verified download.
fn resolveOrInstallZig(
    ctx: *const rig.ops.ProjectContext,
    env: *const std.process.Environ.Map,
    override_spec: ?[]const u8,
) !rig.toolchain.ResolvedZig {
    var req = try rig.toolchain.resolveRequirement(ctx.gpa, ctx.io, ctx.project_dir, env, override_spec);
    defer req.deinit(ctx.gpa);

    if (try rig.toolchain.resolveLocal(ctx.gpa, ctx.io, env, req)) |local| {
        return local;
    }
    // Only initialize HTTP runtime when a remote download is needed, and tear it down before `exec`.
    var session = try FetcherSession.init(ctx.gpa, env);
    defer session.deinit();
    var stderr_file = Io.File.stderr();
    return try rig.toolchain.downloadAndInstall(ctx.gpa, ctx.io, &session.fetcher.?, env, req, &stderr_file);
}

/// Runs the resolved Zig compiler's `build` command at project root with automatic `--fork=` passthrough.
fn cmdBuild(
    ctx: *const rig.ops.ProjectContext,
    env: *const std.process.Environ.Map,
    pass_args: []const []const u8,
) !u8 {
    var resolved = try resolveOrInstallZig(ctx, env, null);
    defer resolved.deinit(ctx.gpa);

    const forks = try rig.patch.collectForkPaths(ctx.gpa, ctx.io, ctx.project_dir);
    defer {
        for (forks) |f| ctx.gpa.free(f);
        ctx.gpa.free(forks);
    }

    var zig_args: std.ArrayList([]const u8) = .empty;
    defer zig_args.deinit(ctx.gpa);
    var owned_flags: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_flags.items) |f| ctx.gpa.free(f);
        owned_flags.deinit(ctx.gpa);
    }

    try zig_args.append(ctx.gpa, "build");
    for (forks) |fork_path| {
        const flag = try ctx.gpa.print("--fork={s}", .{fork_path});
        try owned_flags.append(ctx.gpa, flag);
        try zig_args.append(ctx.gpa, flag);
    }
    try zig_args.appendSlice(ctx.gpa, pass_args);

    const proj_abs = try ctx.project_dir.realPathFileAlloc(ctx.io, ".", ctx.gpa);
    defer ctx.gpa.free(proj_abs);

    return try rig.toolchain.execZig(ctx.gpa, ctx.io, resolved.exe_path, zig_args.items, proj_abs);
}

/// Resolves the matching Zig compiler (local cache/PATH, or verified download) and executes it verbatim.
fn cmdZig(
    ctx: *const rig.ops.ProjectContext,
    env: *const std.process.Environ.Map,
    cwd_override: ?[]const u8,
    args: []const []const u8,
) !u8 {
    const split = rig.toolchain.splitOverrideArg(args);

    var resolved = try resolveOrInstallZig(ctx, env, split.override_spec);
    defer resolved.deinit(ctx.gpa);

    return try rig.toolchain.execZig(ctx.gpa, ctx.io, resolved.exe_path, split.zig_args, cwd_override);
}

fn cmdToolchain(
    ctx: *const rig.ops.ProjectContext,
    env: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    if (args.len == 0) return error.MissingArgument;
    if (args.len != 1 or !std.mem.eql(u8, args[0], "list")) return error.InvalidArgument;

    var inv = try rig.toolchain.listLocal(ctx.gpa, ctx.io, ctx.project_dir, env);
    defer inv.deinit(ctx.gpa);

    const rendered = try inv.format(ctx.gpa);
    defer ctx.gpa.free(rendered);
    try writeOut(ctx.io, rendered);
}

fn cmdSearch(ctx: *const rig.ops.ProjectContext, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len > 1) return error.InvalidArgument;
    if (args.len == 1 and std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;
    const query = if (args.len == 1) args[0] else "";

    var rm = try ctx.loadRigManifestRequired();
    defer rm.deinit(ctx.gpa);

    var session = try FetcherSession.init(ctx.gpa, env);
    defer session.deinit();

    var total_hits: usize = 0;
    for (rm.registries) |reg| {
        const auth = rig.auth.resolveRegistryAuth(reg, env, ctx.auth_store);
        const hits = try rig.index.fetchAndSearchCatalog(ctx.gpa, ctx.io, &session.fetcher.?, reg.name, reg.url, query, auth);
        defer rig.index.freeSearchResults(ctx.gpa, hits);
        total_hits += hits.len;
        for (hits) |h| {
            const line = try ctx.gpa.print("[{s}] {s} ({s}) - {s}\n", .{ h.registry, h.name, h.latest, h.description });
            defer ctx.gpa.free(line);
            try writeOut(ctx.io, line);
        }
    }
    if (total_hits == 0) {
        try writeOut(ctx.io, "no matching packages found.\n");
    }
}

fn cmdInspect(ctx: *const rig.ops.ProjectContext, user_path_dir: Io.Dir, args: []const []const u8) !void {
    if (args.len > 1) return error.InvalidArgument;
    if (args.len == 1 and std.mem.startsWith(u8, args[0], "-")) return error.InvalidArgument;

    const base_dir = if (args.len == 1) user_path_dir else ctx.project_dir;
    const path = if (args.len == 1) args[0] else "build.zig";
    const src = try base_dir.readFileAlloc(ctx.io, path, ctx.gpa, .limited(4 * 1024 * 1024));
    defer ctx.gpa.free(src);

    var rep = try rig.inspect.analyzeBuildZig(ctx.gpa, src);
    defer rep.deinit(ctx.gpa);

    const inferred_name = inferPackageNameNearBuildZig(ctx.gpa, ctx.io, base_dir, path);
    defer if (inferred_name) |n| ctx.gpa.free(n);

    const snippet = try rep.formatWiringSnippet(ctx.gpa, inferred_name orelse "pkg");
    defer ctx.gpa.free(snippet);
    try writeOut(ctx.io, snippet);
}

pub const ParsedAuditArgs = struct {
    osv_path: ?[]const u8 = null,
    allowed_licenses: [][]const u8,
    check_build_zig: bool = false,

    pub fn deinit(self: *ParsedAuditArgs, gpa: Allocator) void {
        gpa.free(self.allowed_licenses);
        self.* = undefined;
    }
};

pub fn parseAuditArgs(gpa: Allocator, args: []const []const u8) !ParsedAuditArgs {
    var osv_path: ?[]const u8 = null;
    var check_build_zig = false;
    var allowed_licenses: std.ArrayList([]const u8) = .empty;
    errdefer allowed_licenses.deinit(gpa);

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--osv")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            osv_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--allow-license")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            var it = std.mem.splitScalar(u8, args[i], ',');
            while (it.next()) |lic| {
                const trimmed = std.mem.trim(u8, lic, " \t");
                if (trimmed.len > 0) try allowed_licenses.append(gpa, trimmed);
            }
        } else if (std.mem.eql(u8, args[i], "--check-build-zig")) {
            check_build_zig = true;
        } else {
            return error.InvalidArgument;
        }
    }

    return .{
        .osv_path = osv_path,
        .allowed_licenses = try allowed_licenses.toOwnedSlice(gpa),
        .check_build_zig = check_build_zig,
    };
}

fn cmdAudit(ctx: *const rig.ops.ProjectContext, user_path_dir: Io.Dir, args: []const []const u8) !void {
    var parsed = try parseAuditArgs(ctx.gpa, args);
    defer parsed.deinit(ctx.gpa);

    const osv_bytes: ?[]u8 = if (parsed.osv_path) |p|
        try user_path_dir.readFileAlloc(ctx.io, p, ctx.gpa, .limited(10 * 1024 * 1024))
    else
        null;
    defer if (osv_bytes) |b| ctx.gpa.free(b);

    var report = try rig.ops.auditProject(ctx, .{
        .osv_bytes = osv_bytes,
        .allowed_licenses = parsed.allowed_licenses,
        .check_build_zig = parsed.check_build_zig,
    });
    defer report.deinit(ctx.gpa);

    for (report.findings) |f| {
        const line = try ctx.gpa.print("[{s}] {s}@{s}: {s}\n", .{ f.kind, f.package_name, f.version, f.detail });
        defer ctx.gpa.free(line);
        try writeOut(ctx.io, line);
    }

    if (report.findings.len == 0) {
        try writeOut(ctx.io, "audit passed: 0 findings\n");
        return;
    }
    return error.AuditFindingsPresent;
}

fn cmdSbom(ctx: *const rig.ops.ProjectContext, args: []const []const u8) !void {
    var format: rig.audit.SbomFormat = .spdx;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--format")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            if (std.mem.eql(u8, args[i], "cyclonedx")) {
                format = .cyclonedx;
            } else if (std.mem.eql(u8, args[i], "spdx")) {
                format = .spdx;
            } else {
                return error.InvalidFormat;
            }
        } else {
            return error.InvalidArgument;
        }
    }

    var root_name_owned: ?[]u8 = null;
    defer if (root_name_owned) |n| ctx.gpa.free(n);
    var root_ver_owned: ?[]u8 = null;
    defer if (root_ver_owned) |v| ctx.gpa.free(v);

    // Virtual workspaces may omit root `build.zig.zon`; fall back to `rig.zon` metadata or dir basename + "0.0.0".
    if (ctx.project_dir.readFileAlloc(ctx.io, "build.zig.zon", ctx.gpa, .limited(10 * 1024 * 1024))) |zon_bytes| {
        defer ctx.gpa.free(zon_bytes);
        var bm = try rig.zon.Manifest.parse(ctx.gpa, zon_bytes);
        defer bm.deinit(ctx.gpa);
        root_name_owned = try ctx.gpa.dupe(u8, bm.name);
        root_ver_owned = try ctx.gpa.dupe(u8, bm.version_raw);
    } else |err| switch (err) {
        error.FileNotFound => {
            var rm_opt = try ctx.loadRigManifestOptional();
            defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);
            if (rm_opt) |rm| {
                if (rm.name) |n| root_name_owned = try ctx.gpa.dupe(u8, n);
                if (try rig.manifest.resolveVersion(&rm, &rm)) |v| root_ver_owned = try ctx.gpa.dupe(u8, v);
            }
            if (root_name_owned == null) {
                const abs = try ctx.project_dir.realPathFileAlloc(ctx.io, ".", ctx.gpa);
                defer ctx.gpa.free(abs);
                root_name_owned = try ctx.gpa.dupe(u8, std.fs.path.basename(abs));
            }
            if (root_ver_owned == null) root_ver_owned = try ctx.gpa.dupe(u8, "0.0.0");
        },
        else => return err,
    }

    const lock_bytes = try ctx.project_dir.readFileAlloc(ctx.io, "rig.lock.zon", ctx.gpa, .limited(10 * 1024 * 1024));
    defer ctx.gpa.free(lock_bytes);
    var lf = try rig.lock.Lockfile.parse(ctx.gpa, lock_bytes);
    defer lf.deinit(ctx.gpa);

    const json = try rig.audit.generateSbom(ctx.gpa, root_name_owned.?, root_ver_owned.?, &lf, format);
    defer ctx.gpa.free(json);
    try writeOut(ctx.io, json);
}

fn cmdIndexGen(ctx: *const rig.ops.ProjectContext, user_path_dir: Io.Dir, args: []const []const u8) !void {
    var url_opt: ?[]const u8 = null;
    var dir_override: ?[]const u8 = null;
    var desc: []const u8 = "";
    var license: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--url")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            url_opt = args[i];
        } else if (std.mem.eql(u8, args[i], "--dir")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            dir_override = args[i];
        } else if (std.mem.eql(u8, args[i], "--desc")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            desc = args[i];
        } else if (std.mem.eql(u8, args[i], "--license")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            license = args[i];
        } else {
            return error.InvalidArgument;
        }
    }

    const url = url_opt orelse return error.MissingArgument;
    const base_dir = if (dir_override != null) user_path_dir else ctx.project_dir;
    var pkg_dir = try base_dir.openDir(ctx.io, dir_override orelse ".", .{ .iterate = true });
    defer pkg_dir.close(ctx.io);

    const shard = try rig.ops.generateIndexShardForDir(ctx.gpa, ctx.io, pkg_dir, url, desc, license);
    defer ctx.gpa.free(shard);
    try writeOut(ctx.io, shard);
}

fn inferPackageNameNearBuildZig(gpa: Allocator, io: Io, base_dir: Io.Dir, build_zig_path: []const u8) ?[]u8 {
    const dir = std.fs.path.dirname(build_zig_path) orelse ".";
    const zon_path = std.fs.path.join(gpa, &.{ dir, "build.zig.zon" }) catch return null;
    defer gpa.free(zon_path);
    const bytes = base_dir.readFileAlloc(io, zon_path, gpa, .limited(4 * 1024 * 1024)) catch return null;
    defer gpa.free(bytes);
    var man = rig.zon.Manifest.parse(gpa, bytes) catch return null;
    defer man.deinit(gpa);
    return gpa.dupe(u8, man.name) catch null;
}

fn friendlyErrorMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.UnknownCommand => "unknown command (run 'rig --help' for usage)",
        error.MissingRigManifest => "rig.zon not found (run 'rig init' to create one)",
        error.ManifestAlreadyExists => "rig.zon already exists (pass --force to overwrite)",
        error.LockfileMissing => "rig.lock.zon is required for --locked/--frozen mode",
        error.InvalidLockfile => "rig.lock.zon is malformed or has an unsupported lock_version",
        error.LockfileOutOfDate => "rig.lock.zon or workspace manifests are out of date (run 'rig sync' to update)",
        error.IncompatibleZigVersion => "local Zig version does not satisfy rig.zon .zig_version constraint",
        error.PackageIdentityMismatch => "rig.zon .name / .fingerprint does not match build.zig.zon (cold identity fields require manual confirmation)",
        error.PackageNameMismatch => "sparse index shard .name does not match requested package",
        error.FingerprintChecksumMismatch => "rig.zon .fingerprint CRC32 checksum does not match .name",
        error.MissingWorkspaceMetadata => "member rig.zon inherits .workspace = true metadata that is not defined in root .workspace",
        error.UnsatisfiableDependencies => "dependency resolution failed (see conflict explanation above)",
        error.MissingRegistry => "referenced registry is not configured in rig.zon .registries",
        error.InvalidRegistryName => "invalid registry name in rig.zon",
        error.InvalidPackageName => "invalid package name",
        error.DuplicateField => "duplicate field detected in manifest or lockfile",
        error.OfflinePackageMissing => "required package is not available in local zig-pkg/ or Zig global cache (--offline)",
        error.OfflineIndexMiss => "required index shard is not cached locally (--offline)",
        error.IncompleteDependencyGraph => "refusing to prune: dependency graph has unresolved edges (run 'rig vendor' or 'rig sync' first)",
        error.HashMismatch => "package content hash verification failed",
        error.AuditFindingsPresent => "audit failed: findings detected",
        error.DependencyNotFound => "dependency not found in manifest or dependency graph",
        error.CannotPatchLocalPath => "local .path dependencies cannot be patched via forks (edit them directly)",
        error.FileAlreadyExists => "patch attempts to create a file that already exists",
        error.InvalidGitUrl => "invalid or unsafe Git repository URL",
        error.InvalidGitRef => "invalid or unsafe Git ref",
        error.GitCloneFailed => "git clone failed",
        error.GitCheckoutFailed => "git checkout failed",
        error.DownloadTooLarge => "downloaded archive exceeded maximum allowed size",
        error.PackageTooLarge => "unpacked package exceeded maximum allowed size",
        error.UnsafeArchiveSymlink => "archive contains a symlink escaping package root",
        error.SymlinkNotAllowed => "patch target path traverses a symlink",
        error.HttpUnauthorized => "HTTP 401 Unauthorized (check ~/.config/rig/auth.zon or token environment variable)",
        error.HttpForbidden => "HTTP 403 Forbidden (check token permissions or rate limit)",
        error.HttpNotFound => "HTTP 404 Not Found",
        error.HttpRateLimited => "HTTP 429 Rate Limited (set GITHUB_TOKEN / ~/.config/rig/auth.zon to increase quota)",
        error.MissingArgument => "missing required argument (run 'rig --help')",
        error.InvalidArgument => "invalid argument (run 'rig --help')",
        error.InvalidSpec => "invalid dependency specification (expected name, name@range, or name=range|url)",
        error.InvalidFormat => "invalid format (expected 'spdx' or 'cyclonedx')",
        error.InvalidZigVersionSpec => "invalid Zig version specification (expected SemVer, range, or 'master')",
        error.ZigNotFound => "no Zig installation found and toolchain cache directory could not be determined",
        error.NoMatchingZigVersion => "no Zig release satisfies the requested version constraint for this platform",
        error.UnsupportedHostPlatform => "current host platform is not supported by official Zig downloads",
        error.InvalidToolchainIndex => "Zig download index JSON is malformed",
        error.ToolchainHashMismatch => "downloaded Zig archive failed SHA-256 integrity verification",
        error.InvalidToolchainArchive => "downloaded Zig archive did not contain a zig executable",
        else => @errorName(err),
    };
}

fn writeOut(io: Io, data: []const u8) !void {
    try Io.File.stdout().writeStreamingAll(io, data);
}

fn writeErr(io: Io, data: []const u8) !void {
    try Io.File.stderr().writeStreamingAll(io, data);
}

test "parseAddArgs supports flexible flag order, --dev, git SemVer --version, and rejects conflicts" {
    const req1 = try parseAddArgs(&.{ "--dev", "--lazy", "zio@^0.20.0" });
    try std.testing.expectEqualStrings("zio", req1.name);
    try std.testing.expect(req1.dev);
    try std.testing.expect(req1.lazy);
    try std.testing.expectEqualStrings("^0.20.0", req1.source.registry.version);

    const req2 = try parseAddArgs(&.{ "zio", "--git", "https://github.com/lalinsky/zio", "--version", "^0.20.0" });
    try std.testing.expectEqualStrings("zio", req2.name);
    try std.testing.expectEqualStrings("https://github.com/lalinsky/zio", req2.source.git.url);
    try std.testing.expectEqualStrings("^0.20.0", req2.source.git.ref.version);

    // Reject conflicting or stray selectors.
    try std.testing.expectError(error.InvalidArgument, parseAddArgs(&.{ "zio", "--tag", "v1.0.0" }));
    try std.testing.expectError(error.InvalidArgument, parseAddArgs(&.{ "zio", "--git", "https://example.com/r", "--tag", "v1", "--rev", "abc" }));
    try std.testing.expectError(error.InvalidArgument, parseAddArgs(&.{ "zio=git+https://example.com/r#v1", "--tag", "v2" }));
    try std.testing.expectError(error.InvalidArgument, parseAddArgs(&.{ "zio", "--path", "./a", "--git", "https://example.com/r" }));
    try std.testing.expectError(error.InvalidArgument, parseAddArgs(&.{ "a", "b" }));
}

test "parseSyncArgs, parseAuditArgs, and parseVendorArgs validate flags strictly" {
    const gpa = std.testing.allocator;

    const s = try parseSyncArgs(&.{ "--upgrade", "zio", "--offline", "--mvs" });
    try std.testing.expect(s.upgrade);
    try std.testing.expectEqualStrings("zio", s.upgrade_pkg.?);
    try std.testing.expect(s.offline);
    try std.testing.expect(s.mvs);
    try std.testing.expectError(error.InvalidArgument, parseSyncArgs(&.{"--unknown"}));
    try std.testing.expectError(error.InvalidArgument, parseSyncArgs(&.{ "--upgrade", "--frozen" }));
    try std.testing.expectError(error.InvalidArgument, parseSyncArgs(&.{ "--upgrade", "--locked" }));

    var a = try parseAuditArgs(gpa, &.{ "--osv", "adv.json", "--allow-license", "MIT, Apache-2.0", "--check-build-zig" });
    defer a.deinit(gpa);
    try std.testing.expectEqualStrings("adv.json", a.osv_path.?);
    try std.testing.expectEqual(@as(usize, 2), a.allowed_licenses.len);
    try std.testing.expect(a.check_build_zig);

    const v = try parseVendorArgs(&.{ "--out", "dist", "--standalone", "--offline" });
    try std.testing.expectEqualStrings("dist", v.out_dir_override.?);
    try std.testing.expect(v.standalone);
    try std.testing.expect(v.offline);
}
