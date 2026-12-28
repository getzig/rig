//! Zig toolchain version resolution, local discovery, verified download, and transparent execution.
//!
//! Pure decision logic (requirement parsing, candidate selection, `index.json` parsing) is separated
//! from filesystem/network I/O so every rule can be tested deterministically in memory.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zio = @import("zio");
const kite = @import("kite");
const semver = @import("semver.zig");
const zon = @import("zon.zig");
const manifest_mod = @import("manifest.zig");
const archive_mod = @import("archive.zig");
const fetch_mod = @import("fetch.zig");
const fs_util = @import("fs_util.zig");

pub const default_index_url = "https://ziglang.org/download/index.json";
pub const zig_exe_name = if (builtin.target.os.tag == .windows) "zig.exe" else "zig";

pub const Error = error{
    InvalidZigVersionSpec,
    ZigNotFound,
    NoMatchingZigVersion,
    UnsupportedHostPlatform,
    InvalidToolchainIndex,
    ToolchainHashMismatch,
    InvalidToolchainArchive,
};

pub const VersionRequirement = union(enum) {
    /// No version declared anywhere: prefer system `PATH` `zig`, then highest cached version.
    any,
    /// Explicit `master` channel (always resolved against the release index's `master` entry).
    master,
    /// Exact version or SemVer range (`0.17.1`, `>=0.17.0`, `~0.17.0`, etc.).
    range: semver.Range,

    pub fn deinit(self: *const VersionRequirement, gpa: Allocator) void {
        switch (self.*) {
            .any, .master => {},
            .range => |r| r.deinit(gpa),
        }
    }

    pub fn parseSpec(gpa: Allocator, raw: []const u8) (Allocator.Error || error{InvalidZigVersionSpec})!VersionRequirement {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) return error.InvalidZigVersionSpec;
        if (std.mem.eql(u8, trimmed, "master")) return .master;
        const r = semver.Range.parse(gpa, trimmed) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidZigVersionSpec,
        };
        return .{ .range = r };
    }
};

pub const SplitArgs = struct {
    override_spec: ?[]const u8,
    zig_args: []const []const u8,
};

/// Extracts an optional leading `+<spec>` version override while preserving all remaining arguments verbatim.
pub fn splitOverrideArg(args: []const []const u8) SplitArgs {
    if (args.len > 0 and args[0].len > 1 and args[0][0] == '+') {
        return .{
            .override_spec = args[0][1..],
            .zig_args = args[1..],
        };
    }
    return .{
        .override_spec = null,
        .zig_args = args,
    };
}

pub const LocalCandidate = struct {
    exe_path: []u8,
    /// Owns the backing buffer for `version.pre` / `version.build` slices when allocated.
    version_raw: ?[]u8 = null,
    version: semver.Version,
    source: Source,

    pub const Source = enum {
        rig_cache,
        system_path,
    };

    pub fn deinit(self: *LocalCandidate, gpa: Allocator) void {
        gpa.free(self.exe_path);
        if (self.version_raw) |v| gpa.free(v);
        self.* = undefined;
    }
};

pub const IndexRelease = struct {
    version_raw: []const u8,
    version: semver.Version,
    tarball_url: []const u8,
    shasum: []const u8,
    is_master: bool,
};

pub const ParsedIndex = struct {
    releases: []const IndexRelease,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *ParsedIndex, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const ResolvedZig = struct {
    exe_path: []u8,
    /// Owns the backing buffer for `version.pre` / `version.build` slices when present.
    version_raw: ?[]u8 = null,
    version: ?semver.Version = null,
    source: Source,

    pub const Source = enum {
        rig_cache,
        system_path,
        downloaded,
    };

    pub fn deinit(self: *ResolvedZig, gpa: Allocator) void {
        gpa.free(self.exe_path);
        if (self.version_raw) |v| gpa.free(v);
        self.* = undefined;
    }
};

pub const RequirementOrigin = enum {
    none,
    cli,
    env,
    rig_manifest,
    workspace_manifest,
    build_manifest,

    pub fn label(self: RequirementOrigin) []const u8 {
        return switch (self) {
            .none => "default",
            .cli => "cli",
            .env => "RIG_ZIG",
            .rig_manifest => "rig.zon",
            .workspace_manifest => "workspace rig.zon",
            .build_manifest => "build.zig.zon",
        };
    }
};

pub const RequirementInfo = struct {
    req: VersionRequirement,
    origin: RequirementOrigin,
    /// Trimmed raw version specification (`null` when `origin == .none`).
    raw: ?[]u8 = null,

    pub fn deinit(self: *RequirementInfo, gpa: Allocator) void {
        self.req.deinit(gpa);
        if (self.raw) |r| gpa.free(r);
        self.* = undefined;
    }
};

pub const Inventory = struct {
    requirement: RequirementInfo,
    candidates: []LocalCandidate,
    /// Index into `candidates` that `rig zig` would select locally, or `null` when none matches.
    active_index: ?usize,

    pub fn deinit(self: *Inventory, gpa: Allocator) void {
        self.requirement.deinit(gpa);
        for (self.candidates) |*c| c.deinit(gpa);
        gpa.free(self.candidates);
        self.* = undefined;
    }

    /// Formats the local toolchain inventory as deterministic human-readable lines.
    pub fn format(self: *const Inventory, gpa: Allocator) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);

        if (self.requirement.raw) |raw| {
            try out.print(gpa, "requirement: {s} ({s})\n", .{ raw, self.requirement.origin.label() });
        } else {
            try out.print(gpa, "requirement: any ({s})\n", .{self.requirement.origin.label()});
        }

        if (self.candidates.len == 0) {
            try out.appendSlice(gpa, "no local zig toolchains found.\n");
            return out.toOwnedSlice(gpa);
        }

        var max_ver_len: usize = 0;
        for (self.candidates) |c| {
            const vlen = if (c.version_raw) |r| r.len else formattedVersionLen(c.version);
            if (vlen > max_ver_len) max_ver_len = vlen;
        }

        for (self.candidates, 0..) |c, i| {
            const marker: u8 = if (self.active_index != null and self.active_index.? == i) '*' else ' ';
            const src_label: []const u8 = switch (c.source) {
                .rig_cache => "rig-cache",
                .system_path => "system",
            };

            try out.print(gpa, "{c} ", .{marker});
            const ver_start = out.items.len;
            if (c.version_raw) |raw| {
                try out.appendSlice(gpa, raw);
            } else {
                try out.print(gpa, "{f}", .{c.version});
            }
            const ver_written = out.items.len - ver_start;
            try out.appendNTimes(gpa, ' ', (max_ver_len -| ver_written) + 2);

            try out.appendSlice(gpa, src_label);
            try out.appendNTimes(gpa, ' ', ("rig-cache".len -| src_label.len) + 2);
            try out.print(gpa, "{s}\n", .{c.exe_path});
        }

        if (self.active_index == null and self.requirement.req != .any) {
            switch (self.requirement.req) {
                .master => try out.appendSlice(gpa, "note: master resolves against the release index on demand\n"),
                .range => try out.appendSlice(gpa, "note: no local zig matches requirement (rig zig will download on demand)\n"),
                .any => {},
            }
        }

        return out.toOwnedSlice(gpa);
    }
};

/// Resolves the project's Zig version requirement in strict priority order:
/// `cli_override` -> `RIG_ZIG` -> `rig.zon` `.zig_version` (with ancestor workspace inheritance) ->
/// `build.zig.zon` `.minimum_zig_version` (`>=ver`) -> `.any`.
pub fn resolveRequirement(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    env: ?*const std.process.Environ.Map,
    cli_override: ?[]const u8,
) !VersionRequirement {
    const info = try resolveRequirementInfo(gpa, io, project_dir, env, cli_override);
    if (info.raw) |r| gpa.free(r);
    return info.req;
}

/// Same as `resolveRequirement`, additionally recording where the requirement came from.
pub fn resolveRequirementInfo(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    env: ?*const std.process.Environ.Map,
    cli_override: ?[]const u8,
) !RequirementInfo {
    if (cli_override) |spec| {
        const trimmed = std.mem.trim(u8, spec, " \t\r\n");
        const req = try VersionRequirement.parseSpec(gpa, trimmed);
        errdefer req.deinit(gpa);
        return .{ .req = req, .origin = .cli, .raw = try gpa.dupe(u8, trimmed) };
    }

    if (env) |e| {
        if (e.get("RIG_ZIG")) |spec| {
            const trimmed = std.mem.trim(u8, spec, " \t\r\n");
            if (trimmed.len > 0) {
                const req = try VersionRequirement.parseSpec(gpa, trimmed);
                errdefer req.deinit(gpa);
                return .{ .req = req, .origin = .env, .raw = try gpa.dupe(u8, trimmed) };
            }
        }
    }

    if (try readProjectRigZigVersion(gpa, io, project_dir)) |found| {
        defer gpa.free(found.raw);
        const trimmed = std.mem.trim(u8, found.raw, " \t\r\n");
        const req = try VersionRequirement.parseSpec(gpa, trimmed);
        errdefer req.deinit(gpa);
        return .{
            .req = req,
            .origin = if (found.from_workspace) .workspace_manifest else .rig_manifest,
            .raw = try gpa.dupe(u8, trimmed),
        };
    }

    if (project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024))) |zon_bytes| {
        defer gpa.free(zon_bytes);
        var bm = try zon.Manifest.parse(gpa, zon_bytes);
        defer bm.deinit(gpa);
        if (bm.minimum_zig_version_raw) |min_ver| {
            const expr = try gpa.print(">={s}", .{min_ver});
            errdefer gpa.free(expr);
            const req = try VersionRequirement.parseSpec(gpa, expr);
            return .{ .req = req, .origin = .build_manifest, .raw = expr };
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    return .{ .req = .any, .origin = .none, .raw = null };
}

const RigZigVersion = struct {
    raw: []u8,
    from_workspace: bool,
};

/// Reads `rig.zon`'s `.zig_version`, walking ancestor directories when `.{ .workspace = true }` is set.
fn readProjectRigZigVersion(gpa: Allocator, io: Io, project_dir: Io.Dir) !?RigZigVersion {
    const bytes = project_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer gpa.free(bytes);

    var rm = try manifest_mod.RigManifest.parse(gpa, bytes);
    defer rm.deinit(gpa);

    const zv = rm.zig_version orelse return null;
    switch (zv) {
        .value => |s| return .{ .raw = try gpa.dupe(u8, s), .from_workspace = false },
        .workspace => {
            if (rm.workspace.zig_version) |wzv| {
                return .{ .raw = try gpa.dupe(u8, wzv), .from_workspace = true };
            }
            return .{ .raw = try findAncestorWorkspaceZigVersion(gpa, io, project_dir), .from_workspace = true };
        },
    }
}

fn findAncestorWorkspaceZigVersion(gpa: Allocator, io: Io, project_dir: Io.Dir) ![]u8 {
    var cur: []u8 = blk: {
        const raw = try project_dir.realPathFileAlloc(io, ".", gpa);
        defer gpa.free(raw);
        break :blk try gpa.dupe(u8, raw);
    };
    defer gpa.free(cur);

    while (true) {
        const parent = std.fs.path.dirname(cur) orelse return error.MissingWorkspaceMetadata;
        if (std.mem.eql(u8, parent, cur)) return error.MissingWorkspaceMetadata;

        const next = try gpa.dupe(u8, parent);
        gpa.free(cur);
        cur = next;

        const candidate = try std.fs.path.join(gpa, &.{ cur, "rig.zon" });
        defer gpa.free(candidate);
        const bytes = Io.Dir.cwd().readFileAlloc(io, candidate, gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer gpa.free(bytes);

        var parent_rm = try manifest_mod.RigManifest.parse(gpa, bytes);
        defer parent_rm.deinit(gpa);
        if (parent_rm.workspace.zig_version) |wzv| {
            return try gpa.dupe(u8, wzv);
        }
    }
}

/// Discovers Rig's user-level toolchain cache directory:
/// `RIG_TOOLCHAIN_DIR` -> `$XDG_CACHE_HOME/rig/toolchains` -> `$HOME/.cache/rig/toolchains` (or `%LOCALAPPDATA%/rig/toolchains`).
pub fn discoverToolchainDir(gpa: Allocator, env: ?*const std.process.Environ.Map) Allocator.Error!?[]u8 {
    const e = env orelse return null;
    if (e.get("RIG_TOOLCHAIN_DIR")) |dir| {
        if (dir.len > 0) return try gpa.dupe(u8, dir);
    }
    if (e.get("XDG_CACHE_HOME")) |xdg| {
        if (xdg.len > 0) return try std.fs.path.join(gpa, &.{ xdg, "rig", "toolchains" });
    }
    if (builtin.target.os.tag == .windows) {
        if (e.get("LOCALAPPDATA")) |local_app| {
            if (local_app.len > 0) return try std.fs.path.join(gpa, &.{ local_app, "rig", "toolchains" });
        }
    } else {
        if (e.get("HOME")) |home| {
            if (home.len > 0) return try std.fs.path.join(gpa, &.{ home, ".cache", "rig", "toolchains" });
        }
    }
    return null;
}

pub fn resolveIndexUrl(env: ?*const std.process.Environ.Map) []const u8 {
    if (env) |e| {
        if (e.get("RIG_ZIG_INDEX_URL")) |u| {
            const trimmed = std.mem.trim(u8, u, " \t\r\n");
            if (trimmed.len > 0) return trimmed;
        }
    }
    return default_index_url;
}

/// Maps a Zig target `(arch, os)` pair to the key format used by `ziglang.org/download/index.json`.
pub fn formatIndexTargetKey(gpa: Allocator, arch: std.Target.Cpu.Arch, os: std.Target.Os.Tag) ![]u8 {
    const arch_str: []const u8 = switch (arch) {
        .x86_64 => "x86_64",
        .aarch64 => "aarch64",
        .x86 => "x86",
        .arm => "arm",
        .riscv64 => "riscv64",
        .powerpc64le => "powerpc64le",
        .loongarch64 => "loongarch64",
        .s390x => "s390x",
        else => return error.UnsupportedHostPlatform,
    };
    const os_str: []const u8 = switch (os) {
        .macos => "macos",
        .linux => "linux",
        .windows => "windows",
        .freebsd => "freebsd",
        .netbsd => "netbsd",
        .openbsd => "openbsd",
        .illumos => "illumos",
        else => return error.UnsupportedHostPlatform,
    };
    return gpa.print("{s}-{s}", .{ arch_str, os_str });
}

/// Selects the best local candidate matching `req`.
/// For ranges, prefers the highest strict SemVer match (stable unless prerelease was requested),
/// falling back to `matchesIncludingPrerelease` so local dev builds still work offline.
pub fn selectBestLocal(candidates: []const LocalCandidate, req: VersionRequirement) ?usize {
    switch (req) {
        .master => return null,
        .any => {
            var best_sys: ?usize = null;
            var best_cache: ?usize = null;
            for (candidates, 0..) |c, i| {
                switch (c.source) {
                    .system_path => if (best_sys == null) {
                        best_sys = i;
                    },
                    .rig_cache => {
                        if (best_cache == null or isBetterVersion(c.version, candidates[best_cache.?].version)) {
                            best_cache = i;
                        }
                    },
                }
            }
            return best_sys orelse best_cache;
        },
        .range => |r| {
            var best_strict: ?usize = null;
            var best_pre: ?usize = null;
            for (candidates, 0..) |c, i| {
                if (r.matches(c.version)) {
                    if (best_strict == null or isBetterVersion(c.version, candidates[best_strict.?].version)) {
                        best_strict = i;
                    }
                } else if (r.matchesIncludingPrerelease(c.version)) {
                    if (best_pre == null or isBetterVersion(c.version, candidates[best_pre.?].version)) {
                        best_pre = i;
                    }
                }
            }
            return best_strict orelse best_pre;
        },
    }
}

/// Parses `ziglang.org/download/index.json` and extracts releases available for `target_key`.
pub fn parseIndexReleases(gpa: Allocator, json_bytes: []const u8, target_key: []const u8) !ParsedIndex {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, json_bytes, .{}) catch {
        return error.InvalidToolchainIndex;
    };
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidToolchainIndex;

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var releases: std.ArrayList(IndexRelease) = .empty;

    var it = parsed.value.object.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (entry.value_ptr.* != .object) continue;
        const ver_obj = entry.value_ptr.object;

        const is_master = std.mem.eql(u8, key, "master");
        const ver_str_raw = if (is_master) blk: {
            const v_val = ver_obj.get("version") orelse continue;
            if (v_val != .string) continue;
            break :blk v_val.string;
        } else key;

        const target_val = ver_obj.get(target_key) orelse continue;
        if (target_val != .object) continue;

        const tb_val = target_val.object.get("tarball") orelse continue;
        const sha_val = target_val.object.get("shasum") orelse continue;
        if (tb_val != .string or sha_val != .string) continue;
        if (tb_val.string.len == 0 or !isValidSha256Hex(sha_val.string)) continue;
        if (!isSafeVersionDirName(ver_str_raw)) continue;

        const ver_owned = try arena.dupe(u8, ver_str_raw);
        const parsed_ver = semver.Version.parse(ver_owned) catch continue;

        try releases.append(arena, .{
            .version_raw = ver_owned,
            .version = parsed_ver,
            .tarball_url = try arena.dupe(u8, tb_val.string),
            .shasum = try arena.dupe(u8, sha_val.string),
            .is_master = is_master,
        });
    }

    return .{
        .releases = try releases.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Selects the highest matching release from a parsed `index.json`.
/// Never pulls `master` implicitly unless `.master` was requested or the range explicitly names a prerelease.
pub fn selectIndexRelease(releases: []const IndexRelease, req: VersionRequirement) ?IndexRelease {
    switch (req) {
        .master => {
            for (releases) |rel| if (rel.is_master) return rel;
            return null;
        },
        .any => {
            var best: ?IndexRelease = null;
            for (releases) |rel| {
                if (rel.is_master or rel.version.pre != null) continue;
                if (best == null or isBetterVersion(rel.version, best.?.version)) best = rel;
            }
            return best;
        },
        .range => |r| {
            var best: ?IndexRelease = null;
            for (releases) |rel| {
                if (!r.matches(rel.version)) continue;
                if (best == null or isBetterVersion(rel.version, best.?.version)) best = rel;
            }
            return best;
        },
    }
}

/// Lists all locally installed Zig toolchains (Rig cache + system `PATH`) without network I/O,
/// sorted deterministically by descending SemVer, and marks whichever one `rig zig` would pick.
pub fn listLocal(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    env: ?*const std.process.Environ.Map,
) !Inventory {
    var req_info = try resolveRequirementInfo(gpa, io, project_dir, env, null);
    errdefer req_info.deinit(gpa);

    const self_real = resolveSelfRealPath(gpa, io);
    defer if (self_real) |s| gpa.free(s);

    var candidates: std.ArrayList(LocalCandidate) = .empty;
    errdefer {
        for (candidates.items) |*c| c.deinit(gpa);
        candidates.deinit(gpa);
    }

    const tc_dir_opt = try discoverToolchainDir(gpa, env);
    defer if (tc_dir_opt) |d| gpa.free(d);
    if (tc_dir_opt) |tc_dir| {
        try collectCachedCandidates(gpa, io, tc_dir, &candidates);
    }
    try collectPathCandidates(gpa, io, env, self_real, &candidates);

    // Compute active choice before sorting so `.any` preserves OS `PATH` precedence.
    var active_path: ?[]u8 = null;
    defer if (active_path) |p| gpa.free(p);
    var active_source: ?LocalCandidate.Source = null;
    if (selectBestLocal(candidates.items, req_info.req)) |idx| {
        active_path = try gpa.dupe(u8, candidates.items[idx].exe_path);
        active_source = candidates.items[idx].source;
    }

    std.mem.sortUnstable(LocalCandidate, candidates.items, {}, localCandidateDisplayLessThan);

    var active_index: ?usize = null;
    if (active_path) |ap| {
        for (candidates.items, 0..) |c, i| {
            if (c.source == active_source.? and isSameExePath(c.exe_path, ap)) {
                active_index = i;
                break;
            }
        }
    }

    return .{
        .requirement = req_info,
        .candidates = try candidates.toOwnedSlice(gpa),
        .active_index = active_index,
    };
}

fn localCandidateDisplayLessThan(_: void, a: LocalCandidate, b: LocalCandidate) bool {
    const ord = semver.compare(a.version, b.version);
    if (ord != .eq) return ord == .gt;
    if (a.source != b.source) return a.source == .rig_cache;
    return std.mem.lessThan(u8, a.exe_path, b.exe_path);
}

fn formattedVersionLen(v: semver.Version) usize {
    var buf: [64]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{f}", .{v}) catch return 0;
    return s.len;
}

/// Attempts zero-network local resolution against Rig's toolchain cache and system `PATH`.
pub fn resolveLocal(
    gpa: Allocator,
    io: Io,
    env: ?*const std.process.Environ.Map,
    req: VersionRequirement,
) !?ResolvedZig {
    // `.master` always consults the index to know the current dev build version.
    if (req == .master) return null;

    const self_real = resolveSelfRealPath(gpa, io);
    defer if (self_real) |s| gpa.free(s);

    // Fast path for `.any`: use the first non-self `zig` on `PATH` without spawning `zig version`.
    if (req == .any) {
        if (try findFirstSystemZig(gpa, io, env, self_real)) |sys_exe| {
            return .{ .exe_path = sys_exe, .version = null, .source = .system_path };
        }
    }

    var candidates: std.ArrayList(LocalCandidate) = .empty;
    defer {
        for (candidates.items) |*c| c.deinit(gpa);
        candidates.deinit(gpa);
    }

    const tc_dir_opt = try discoverToolchainDir(gpa, env);
    defer if (tc_dir_opt) |d| gpa.free(d);
    if (tc_dir_opt) |tc_dir| {
        try collectCachedCandidates(gpa, io, tc_dir, &candidates);
    }

    // Exact single-version cache hit avoids invoking external `zig version` on PATH.
    if (exactVersionFromReq(req)) |exact_ver| {
        for (candidates.items) |c| {
            if (semver.compare(c.version, exact_ver) == .eq) {
                return try resolvedFromCandidate(gpa, c, .rig_cache);
            }
        }
    }

    try collectPathCandidates(gpa, io, env, self_real, &candidates);

    const best_idx = selectBestLocal(candidates.items, req) orelse return null;
    const chosen = candidates.items[best_idx];
    return try resolvedFromCandidate(gpa, chosen, switch (chosen.source) {
        .rig_cache => .rig_cache,
        .system_path => .system_path,
    });
}

/// Detects the effective local Zig version for commands like `sync`/`add`/`update` without
/// triggering network downloads. Resolves against the project's requirement first, then falls
/// back to any local Zig so incompatibilities are reported honestly rather than masked by `fallback`.
/// Any `pre`/`build` slices on the returned `Version` are allocated in `arena`.
pub fn detectTargetZigVersion(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    project_dir: Io.Dir,
    env: ?*const std.process.Environ.Map,
    fallback: semver.Version,
) semver.Version {
    var req = resolveRequirement(gpa, io, project_dir, env, null) catch .any;
    defer req.deinit(gpa);

    var resolved_opt = (resolveLocal(gpa, io, env, req) catch null) orelse blk: {
        if (req == .any) break :blk null;
        break :blk resolveLocal(gpa, io, env, .any) catch null;
    };
    defer if (resolved_opt) |*r| r.deinit(gpa);

    const resolved = resolved_opt orelse return fallback;
    if (resolved.version_raw) |raw| {
        const dup = arena.dupe(u8, raw) catch return fallback;
        return semver.Version.parse(dup) catch fallback;
    }

    const probed = probeExeVersion(gpa, io, resolved.exe_path) orelse return fallback;
    defer gpa.free(probed);
    const dup = arena.dupe(u8, probed) catch return fallback;
    return semver.Version.parse(dup) catch fallback;
}

/// Fetches `index.json`, selects the matching release for the current host, downloads and verifies
/// its SHA-256 checksum, extracts safely, and atomically installs it into Rig's toolchain cache.
pub fn downloadAndInstall(
    gpa: Allocator,
    io: Io,
    fetcher: *fetch_mod.Fetcher,
    env: ?*const std.process.Environ.Map,
    req: VersionRequirement,
    status_writer: ?*Io.File,
) !ResolvedZig {
    const tc_dir_path = (try discoverToolchainDir(gpa, env)) orelse return error.ZigNotFound;
    defer gpa.free(tc_dir_path);

    const target_key = try formatIndexTargetKey(gpa, builtin.target.cpu.arch, builtin.target.os.tag);
    defer gpa.free(target_key);

    const index_url = resolveIndexUrl(env);
    var dl = try fetcher.getBytes(index_url, .{ .max_bytes = 16 * 1024 * 1024 });
    defer dl.deinit(gpa);

    var index = try parseIndexReleases(gpa, dl.bytes, target_key);
    defer index.deinit(gpa);

    const rel = selectIndexRelease(index.releases, req) orelse return error.NoMatchingZigVersion;
    return try installRelease(gpa, io, fetcher, tc_dir_path, rel, status_writer);
}

/// Downloads, verifies SHA-256, extracts, and atomically commits a single `IndexRelease` into `tc_dir_path`.
pub fn installRelease(
    gpa: Allocator,
    io: Io,
    fetcher: *fetch_mod.Fetcher,
    tc_dir_path: []const u8,
    rel: IndexRelease,
    status_writer: ?*Io.File,
) !ResolvedZig {
    if (!isSafeVersionDirName(rel.version_raw)) return error.InvalidToolchainIndex;
    if (!isValidSha256Hex(rel.shasum)) return error.InvalidToolchainIndex;

    try Io.Dir.cwd().createDirPath(io, tc_dir_path);
    var tc_dir = try Io.Dir.cwd().openDir(io, tc_dir_path, .{ .iterate = true });
    defer tc_dir.close(io);

    // Cache hit (for `.master` or concurrent installs that already finished).
    if (try cachedExeAbsPath(gpa, io, tc_dir, rel.version_raw)) |exe_abs| {
        errdefer gpa.free(exe_abs);
        return try resolvedWithVersion(gpa, exe_abs, rel.version_raw, .rig_cache);
    }

    if (status_writer) |sw| {
        const note = try gpa.print("rig: downloading zig {s}...\n", .{rel.version_raw});
        defer gpa.free(note);
        sw.writeStreamingAll(io, note) catch {};
    }

    const tok = fs_util.nextTempToken(io);
    const stage_rel = try gpa.print(".stage-{x}-{d}", .{ tok.nonce, tok.seq });
    defer gpa.free(stage_rel);

    try tc_dir.createDirPath(io, stage_rel);
    defer tc_dir.deleteTree(io, stage_rel) catch {};

    var stage_dir = try tc_dir.openDir(io, stage_rel, .{ .iterate = true });
    defer stage_dir.close(io);

    const served = try fetcher.downloadToFile(io, stage_dir, "archive.pkg", rel.tarball_url, .{
        .max_bytes = 256 * 1024 * 1024,
    });
    defer gpa.free(served);

    const actual_sha = try sha256FileHex(gpa, io, stage_dir, "archive.pkg");
    if (!std.ascii.eqlIgnoreCase(&actual_sha, rel.shasum)) {
        return error.ToolchainHashMismatch;
    }

    try stage_dir.createDirPath(io, "extract");
    {
        var extract_dir = try stage_dir.openDir(io, "extract", .{ .iterate = true });
        defer extract_dir.close(io);
        _ = try archive_mod.extractArchiveFile(gpa, io, stage_dir, "archive.pkg", rel.tarball_url, extract_dir);
    }

    const root_rel = (try findToolchainRoot(gpa, io, stage_dir, "extract")) orelse return error.InvalidToolchainArchive;
    defer gpa.free(root_rel);

    // Audit symlinks inside the final toolchain root before publishing to cache.
    {
        var root_dir = try stage_dir.openDir(io, root_rel, .{ .iterate = true });
        defer root_dir.close(io);
        try archive_mod.verifyTreeSymlinksWithinRoot(gpa, io, root_dir);
    }

    const src_from_tc = try std.fs.path.join(gpa, &.{ stage_rel, root_rel });
    defer gpa.free(src_from_tc);

    Io.Dir.rename(tc_dir, src_from_tc, tc_dir, rel.version_raw, io) catch |err| switch (err) {
        error.DirNotEmpty, error.AccessDenied => {
            // Another concurrent `rig zig` process won the race; verify target exists before succeeding.
            if (try cachedExeAbsPath(gpa, io, tc_dir, rel.version_raw)) |exe_abs| {
                errdefer gpa.free(exe_abs);
                return try resolvedWithVersion(gpa, exe_abs, rel.version_raw, .rig_cache);
            }
            return err;
        },
        else => return err,
    };

    const exe_abs = (try cachedExeAbsPath(gpa, io, tc_dir, rel.version_raw)) orelse return error.InvalidToolchainArchive;
    errdefer gpa.free(exe_abs);
    return try resolvedWithVersion(gpa, exe_abs, rel.version_raw, .downloaded);
}

/// Executes `exe_path` with `zig_args` verbatim, preserving stdio, TTY, and CWD.
/// Uses `execve` (`std.process.replace`) on POSIX for zero wrapper overhead and `spawn` on Windows.
pub fn execZig(
    gpa: Allocator,
    io: Io,
    exe_path: []const u8,
    zig_args: []const []const u8,
    cwd_override: ?[]const u8,
) !u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.ensureTotalCapacity(gpa, 1 + zig_args.len);
    argv.appendAssumeCapacity(exe_path);
    argv.appendSliceAssumeCapacity(zig_args);

    const cwd: std.process.Child.Cwd = if (cwd_override) |p| .{ .path = p } else .inherit;

    if (std.process.can_replace) {
        return std.process.replace(io, .{
            .exe = .{ .path = Io.Dir.cwd() },
            .argv = argv.items,
            .cwd = cwd,
        });
    }

    var child = try std.process.spawn(io, .{
        .exe = .{ .path = Io.Dir.cwd() },
        .argv = argv.items,
        .cwd = cwd,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    const term = try child.wait(io);
    return switch (term) {
        .exited => |code| code,
        else => 1,
    };
}

fn isBetterVersion(a: semver.Version, b: semver.Version) bool {
    return semver.compare(a, b) == .gt;
}

fn resolvedFromCandidate(gpa: Allocator, c: LocalCandidate, source: ResolvedZig.Source) Allocator.Error!ResolvedZig {
    const exe = try gpa.dupe(u8, c.exe_path);
    errdefer gpa.free(exe);
    if (c.version_raw) |raw| {
        return try resolvedWithVersion(gpa, exe, raw, source);
    }
    return .{ .exe_path = exe, .version = c.version, .source = source };
}

fn resolvedWithVersion(gpa: Allocator, exe_owned: []u8, ver_raw: []const u8, source: ResolvedZig.Source) Allocator.Error!ResolvedZig {
    const ver_dup = try gpa.dupe(u8, ver_raw);
    const parsed = semver.Version.parse(ver_dup) catch {
        gpa.free(ver_dup);
        return .{ .exe_path = exe_owned, .source = source };
    };
    return .{
        .exe_path = exe_owned,
        .version_raw = ver_dup,
        .version = parsed,
        .source = source,
    };
}

fn exactVersionFromReq(req: VersionRequirement) ?semver.Version {
    switch (req) {
        .range => |r| {
            if (r.branches.len == 1 and r.branches[0].len == 1) {
                const c = r.branches[0][0];
                if (c.op == .eq and c.precision == .patch) return c.version;
            }
            return null;
        },
        else => return null,
    }
}

fn isValidSha256Hex(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn isSafeVersionDirName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (name[0] == '.') return false;
    for (name) |c| {
        if (c == '/' or c == '\\' or c == 0 or c < 0x20 or c == 0x7f) return false;
        if (c == ':' or c == '*' or c == '?' or c == '"' or c == '<' or c == '>' or c == '|') return false;
    }
    if (std.mem.find(u8, name, "..") != null) return false;
    return true;
}

fn sha256FileHex(gpa: Allocator, io: Io, dir: Io.Dir, sub_path: []const u8) ![64]u8 {
    var file = try dir.openFile(io, sub_path, .{});
    defer file.close(io);

    const buf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(buf);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var fr: Io.File.Reader = .init(file, io, buf);
    var chunk: [16 * 1024]u8 = undefined;
    while (true) {
        const n = try fr.interface.readSliceShort(&chunk);
        if (n == 0) break;
        hasher.update(chunk[0..n]);
    }

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

fn findToolchainRoot(gpa: Allocator, io: Io, root: Io.Dir, start_rel: []const u8) !?[]u8 {
    var cur = try gpa.dupe(u8, start_rel);
    errdefer gpa.free(cur);

    var depth: usize = 0;
    while (depth < 4) : (depth += 1) {
        var dir = try root.openDir(io, cur, .{ .iterate = true });
        defer dir.close(io);

        if (isExecutableFile(io, dir, zig_exe_name)) return cur;

        var single_subdir: ?[]u8 = null;
        defer if (single_subdir) |s| gpa.free(s);

        var visible_count: usize = 0;
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            if (std.mem.startsWith(u8, entry.name, "._")) continue;
            visible_count += 1;
            if (entry.kind == .directory and visible_count == 1) {
                single_subdir = try gpa.dupe(u8, entry.name);
            }
        }
        if (visible_count != 1 or single_subdir == null) break;

        const next = try std.fs.path.join(gpa, &.{ cur, single_subdir.? });
        gpa.free(cur);
        cur = next;
    }

    gpa.free(cur);
    return null;
}

fn cachedExeAbsPath(gpa: Allocator, io: Io, tc_dir: Io.Dir, version_dir: []const u8) !?[]u8 {
    const rel = try std.fs.path.join(gpa, &.{ version_dir, zig_exe_name });
    defer gpa.free(rel);
    if (!isExecutableFile(io, tc_dir, rel)) return null;
    const real = tc_dir.realPathFileAlloc(io, rel, gpa) catch return null;
    defer gpa.free(real);
    return try gpa.dupe(u8, real);
}

fn isExecutableFile(io: Io, dir: Io.Dir, sub_path: []const u8) bool {
    const stat = dir.statFile(io, sub_path, .{}) catch return false;
    if (stat.kind != .file) return false;
    if (builtin.target.os.tag == .windows) return true;
    return (stat.permissions.toMode() & 0o111) != 0;
}

fn resolveSelfRealPath(gpa: Allocator, io: Io) ?[]u8 {
    const self_exe = std.process.executablePathAlloc(io, gpa) catch return null;
    defer gpa.free(self_exe);
    const real = Io.Dir.cwd().realPathFileAlloc(io, self_exe, gpa) catch {
        return gpa.dupe(u8, self_exe) catch null;
    };
    defer gpa.free(real);
    return gpa.dupe(u8, real) catch null;
}

fn isSameExePath(a: []const u8, b: []const u8) bool {
    return if (builtin.target.os.tag == .windows)
        std.ascii.eqlIgnoreCase(a, b)
    else
        std.mem.eql(u8, a, b);
}

fn findFirstSystemZig(
    gpa: Allocator,
    io: Io,
    env: ?*const std.process.Environ.Map,
    self_real: ?[]const u8,
) !?[]u8 {
    const e = env orelse return null;
    const path_env = e.get("PATH") orelse return null;

    var it = std.mem.splitScalar(u8, path_env, std.fs.path.delimiter);
    while (it.next()) |dir_entry| {
        if (dir_entry.len == 0) continue;
        const cand = try std.fs.path.join(gpa, &.{ dir_entry, zig_exe_name });
        defer gpa.free(cand);
        if (!isExecutableFile(io, Io.Dir.cwd(), cand)) continue;

        const real_z = Io.Dir.cwd().realPathFileAlloc(io, cand, gpa) catch continue;
        defer gpa.free(real_z);
        if (self_real) |sr| {
            if (isSameExePath(real_z, sr)) continue;
        }
        return try gpa.dupe(u8, real_z);
    }
    return null;
}

fn collectCachedCandidates(
    gpa: Allocator,
    io: Io,
    tc_dir_path: []const u8,
    out: *std.ArrayList(LocalCandidate),
) !void {
    var tc_dir = Io.Dir.cwd().openDir(io, tc_dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return,
        else => return err,
    };
    defer tc_dir.close(io);

    var it = tc_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        if (entry.name.len == 0 or entry.name[0] == '.') continue;
        // Validate version from directory name first to keep cache scanning zero-subprocess.
        _ = semver.Version.parse(entry.name) catch continue;

        const exe_abs = (try cachedExeAbsPath(gpa, io, tc_dir, entry.name)) orelse continue;
        errdefer gpa.free(exe_abs);

        const ver_raw = try gpa.dupe(u8, entry.name);
        errdefer gpa.free(ver_raw);
        const ver = semver.Version.parse(ver_raw) catch {
            gpa.free(ver_raw);
            gpa.free(exe_abs);
            continue;
        };
        try out.append(gpa, .{
            .exe_path = exe_abs,
            .version_raw = ver_raw,
            .version = ver,
            .source = .rig_cache,
        });
    }
}

fn collectPathCandidates(
    gpa: Allocator,
    io: Io,
    env: ?*const std.process.Environ.Map,
    self_real: ?[]const u8,
    out: *std.ArrayList(LocalCandidate),
) !void {
    const e = env orelse return;
    const path_env = e.get("PATH") orelse return;

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var sit = seen.keyIterator();
        while (sit.next()) |k| gpa.free(k.*);
        seen.deinit(gpa);
    }

    var it = std.mem.splitScalar(u8, path_env, std.fs.path.delimiter);
    while (it.next()) |dir_entry| {
        if (dir_entry.len == 0) continue;
        const cand = try std.fs.path.join(gpa, &.{ dir_entry, zig_exe_name });
        defer gpa.free(cand);
        if (!isExecutableFile(io, Io.Dir.cwd(), cand)) continue;

        const real_z = Io.Dir.cwd().realPathFileAlloc(io, cand, gpa) catch continue;
        defer gpa.free(real_z);
        if (self_real) |sr| {
            if (isSameExePath(real_z, sr)) continue;
        }
        if (seen.contains(real_z)) continue;
        try seen.put(gpa, try gpa.dupe(u8, real_z), {});

        const ver_str = probeExeVersion(gpa, io, real_z) orelse continue;
        const ver = semver.Version.parse(ver_str) catch {
            gpa.free(ver_str);
            continue;
        };
        const exe_dup = gpa.dupe(u8, real_z) catch |err| {
            gpa.free(ver_str);
            return err;
        };
        try out.append(gpa, .{
            .exe_path = exe_dup,
            .version_raw = ver_str,
            .version = ver,
            .source = .system_path,
        });
    }
}

fn probeExeVersion(gpa: Allocator, io: Io, exe_path: []const u8) ?[]u8 {
    const res = std.process.run(gpa, io, .{
        .argv = &.{ exe_path, "version" },
        .stdout_limit = .limited(256),
        .stderr_limit = .limited(1024),
    }) catch return null;
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    if (res.term != .exited or res.term.exited != 0) return null;
    const trimmed = std.mem.trim(u8, res.stdout, " \t\r\n");
    if (trimmed.len == 0) return null;
    return gpa.dupe(u8, trimmed) catch null;
}

// --- Tests ---

test "splitOverrideArg extracts leading +spec and leaves normal args untouched" {
    const s1 = splitOverrideArg(&.{ "+0.17.1", "build", "--help" });
    try std.testing.expectEqualStrings("0.17.1", s1.override_spec.?);
    try std.testing.expectEqual(@as(usize, 2), s1.zig_args.len);
    try std.testing.expectEqualStrings("build", s1.zig_args[0]);
    try std.testing.expectEqualStrings("--help", s1.zig_args[1]);

    const s2 = splitOverrideArg(&.{"--help"});
    try std.testing.expect(s2.override_spec == null);
    try std.testing.expectEqual(@as(usize, 1), s2.zig_args.len);

    // Lone "+" is not a valid override spec and passes through verbatim.
    const s3 = splitOverrideArg(&.{"+"});
    try std.testing.expect(s3.override_spec == null);
    try std.testing.expectEqual(@as(usize, 1), s3.zig_args.len);
}

test "resolveRequirement follows priority: CLI > RIG_ZIG > rig.zon (with workspace) > build.zig.zon > any" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Workspace root defines `.workspace.zig_version = "~0.17.0"`, member inherits it.
    try tmp.dir.writeFile(io, .{
        .sub_path = "rig.zon",
        .data =
        \\.{
        \\    .schema = 1,
        \\    .workspace = .{
        \\        .members = .{ "crates/app" },
        \\        .zig_version = "~0.17.0",
        \\    },
        \\}
        \\
        ,
    });
    try tmp.dir.createDirPath(io, "crates/app");
    try tmp.dir.writeFile(io, .{
        .sub_path = "crates/app/rig.zon",
        .data =
        \\.{
        \\    .schema = 1,
        \\    .zig_version = .{ .workspace = true },
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "crates/app/build.zig.zon",
        .data =
        \\.{
        \\    .name = .app,
        \\    .version = "0.1.0",
        \\    .minimum_zig_version = "0.16.0",
        \\    .paths = .{ "" },
        \\}
        \\
        ,
    });

    var app_dir = try tmp.dir.openDir(io, "crates/app", .{ .iterate = true });
    defer app_dir.close(io);

    // 1. Member inherits workspace `~0.17.0` over build.zig.zon `0.16.0`.
    var r1 = try resolveRequirement(gpa, io, app_dir, null, null);
    defer r1.deinit(gpa);
    try std.testing.expect(r1.range.matches(try semver.Version.parse("0.17.2")));
    try std.testing.expect(!r1.range.matches(try semver.Version.parse("0.16.0")));

    // 2. `RIG_ZIG` overrides manifest.
    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("RIG_ZIG", "0.16.0");
    var r2 = try resolveRequirement(gpa, io, app_dir, &env_map, null);
    defer r2.deinit(gpa);
    try std.testing.expect(r2.range.matches(try semver.Version.parse("0.16.0")));
    try std.testing.expect(!r2.range.matches(try semver.Version.parse("0.17.1")));

    // 3. CLI `+spec` overrides `RIG_ZIG`.
    var r3 = try resolveRequirement(gpa, io, app_dir, &env_map, "master");
    defer r3.deinit(gpa);
    try std.testing.expect(r3 == .master);

    // 4. Fallback to `build.zig.zon` `.minimum_zig_version` (`>=ver`) when `rig.zon` absent.
    try tmp.dir.createDirPath(io, "plain");
    try tmp.dir.writeFile(io, .{
        .sub_path = "plain/build.zig.zon",
        .data = ".{ .name = .plain, .version = \"0.1.0\", .minimum_zig_version = \"0.17.0\", .paths = .{ \"\" } }\n",
    });
    var plain_dir = try tmp.dir.openDir(io, "plain", .{});
    defer plain_dir.close(io);
    var r4 = try resolveRequirement(gpa, io, plain_dir, null, null);
    defer r4.deinit(gpa);
    try std.testing.expect(r4.range.matches(try semver.Version.parse("0.17.1")));
    try std.testing.expect(!r4.range.matches(try semver.Version.parse("0.16.9")));

    // 5. No manifests -> `.any`.
    try tmp.dir.createDirPath(io, "empty");
    var empty_dir = try tmp.dir.openDir(io, "empty", .{});
    defer empty_dir.close(io);
    var r5 = try resolveRequirement(gpa, io, empty_dir, null, null);
    defer r5.deinit(gpa);
    try std.testing.expect(r5 == .any);
}

test "selectBestLocal and selectIndexRelease enforce SemVer and prerelease boundaries" {
    const gpa = std.testing.allocator;

    const cands = [_]LocalCandidate{
        .{ .exe_path = @constCast("/a/0.16.0/zig"), .version = try semver.Version.parse("0.16.0"), .source = .rig_cache },
        .{ .exe_path = @constCast("/a/0.17.1/zig"), .version = try semver.Version.parse("0.17.1"), .source = .rig_cache },
        .{ .exe_path = @constCast("/a/0.18.0-dev/zig"), .version = try semver.Version.parse("0.18.0-dev.5"), .source = .rig_cache },
    };

    // Range `>=0.17.0` picks highest stable (0.17.1), never silently jumping to `0.18.0-dev.5`.
    var req_gte = try VersionRequirement.parseSpec(gpa, ">=0.17.0");
    defer req_gte.deinit(gpa);
    try std.testing.expectEqual(@as(?usize, 1), selectBestLocal(&cands, req_gte));

    // Range `<0.18.0` rejects `0.18.0-dev.5` even if it's the only candidate.
    var req_lt = try VersionRequirement.parseSpec(gpa, ">=0.17.5 <0.18.0");
    defer req_lt.deinit(gpa);
    try std.testing.expectEqual(@as(?usize, null), selectBestLocal(&cands, req_lt));

    // When only a compatible dev build exists locally, `~0.17.0` accepts `0.17.1-dev.42` offline.
    const dev_only = [_]LocalCandidate{
        .{ .exe_path = @constCast("/a/0.17.1-dev/zig"), .version = try semver.Version.parse("0.17.1-dev.42"), .source = .system_path },
    };
    var req_tilde = try VersionRequirement.parseSpec(gpa, "~0.17.0");
    defer req_tilde.deinit(gpa);
    try std.testing.expectEqual(@as(?usize, 0), selectBestLocal(&dev_only, req_tilde));

    // Index parsing and selection across host triples.
    const key = try formatIndexTargetKey(gpa, .aarch64, .macos);
    defer gpa.free(key);
    try std.testing.expectEqualStrings("aarch64-macos", key);

    const mock_index =
        \\{
        \\  "master": {
        \\    "version": "0.18.0-dev.100+abcdef01",
        \\    "aarch64-macos": { "tarball": "https://ziglang.org/builds/master.tar.xz", "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
        \\  },
        \\  "0.17.1": {
        \\    "aarch64-macos": { "tarball": "https://ziglang.org/download/0.17.1/zig.tar.xz", "shasum": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
        \\  },
        \\  "0.16.0": {
        \\    "aarch64-macos": { "tarball": "https://ziglang.org/download/0.16.0/zig.tar.xz", "shasum": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }
        \\  }
        \\}
    ;
    var parsed = try parseIndexReleases(gpa, mock_index, "aarch64-macos");
    defer parsed.deinit(gpa);

    const sel_range = selectIndexRelease(parsed.releases, req_gte).?;
    try std.testing.expectEqualStrings("0.17.1", sel_range.version_raw);
    try std.testing.expect(!sel_range.is_master);

    const sel_master = selectIndexRelease(parsed.releases, .master).?;
    try std.testing.expectEqualStrings("0.18.0-dev.100+abcdef01", sel_master.version_raw);
    try std.testing.expect(sel_master.is_master);
}

test "installRelease verifies SHA-256, extracts atomically, reuses cache, and rejects tampering" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Build a minimal valid `.tar` archive containing `zig-test-0.17.1/zig[.exe]`.
    var tar_buf: std.Io.Writer.Allocating = .init(gpa);
    defer tar_buf.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
    const entry_path = "zig-test-0.17.1/" ++ zig_exe_name;
    try tw.writeFileBytes(entry_path, "#!/bin/sh\necho 0.17.1\n", .{ .mode = 0o755 });
    try tar_buf.writer.splatByteAll(0, 1024);
    const tar_bytes = tar_buf.written();

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(tar_bytes, &digest, .{});
    const good_sha = std.fmt.bytesToHex(digest, .lower);
    const bad_sha = "0000000000000000000000000000000000000000000000000000000000000000";

    const tc_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tc_abs);
    const tc_dir = try std.fs.path.join(gpa, &.{ tc_abs, "toolchains" });
    defer gpa.free(tc_dir);

    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    // 1. Tampered SHA-256 is rejected and leaves no installed directory.
    try mock.pushResponse(.{ .status = .ok, .body = tar_bytes });
    try std.testing.expectError(error.ToolchainHashMismatch, installRelease(gpa, io, &fetcher, tc_dir, .{
        .version_raw = "0.17.1",
        .version = try semver.Version.parse("0.17.1"),
        .tarball_url = "https://ziglang.org/download/0.17.1/zig.tar",
        .shasum = bad_sha,
        .is_master = false,
    }, null));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, "toolchains/0.17.1", .{}));

    // 2. Valid SHA-256 installs atomically into `toolchains/0.17.1/`.
    try mock.pushResponse(.{ .status = .ok, .body = tar_bytes });
    var installed = try installRelease(gpa, io, &fetcher, tc_dir, .{
        .version_raw = "0.17.1",
        .version = try semver.Version.parse("0.17.1"),
        .tarball_url = "https://ziglang.org/download/0.17.1/zig.tar",
        .shasum = &good_sha,
        .is_master = false,
    }, null);
    defer installed.deinit(gpa);
    try std.testing.expectEqual(ResolvedZig.Source.downloaded, installed.source);
    try std.testing.expect(std.mem.endsWith(u8, installed.exe_path, zig_exe_name));

    // 3. Second call hits local cache with zero HTTP requests.
    var cached = try installRelease(gpa, io, &fetcher, tc_dir, .{
        .version_raw = "0.17.1",
        .version = try semver.Version.parse("0.17.1"),
        .tarball_url = "https://ziglang.org/download/0.17.1/zig.tar",
        .shasum = &good_sha,
        .is_master = false,
    }, null);
    defer cached.deinit(gpa);
    try std.testing.expectEqual(ResolvedZig.Source.rig_cache, cached.source);
    try mock.expectDrained();
}

test "resolveLocal skips self executable on PATH to prevent recursive loops" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const self_real = resolveSelfRealPath(gpa, io) orelse return error.SkipZigTest;
    defer gpa.free(self_real);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);

    // Put a symlink named `zig` pointing to the current test binary first on PATH,
    // and a non-executable file named `zig` in a second PATH dir; both must be skipped.
    if (builtin.target.os.tag != .windows) {
        try tmp.dir.createDirPath(io, "bin_self");
        try tmp.dir.symLink(io, self_real, "bin_self/" ++ zig_exe_name, .{});

        try tmp.dir.createDirPath(io, "bin_noexec");
        var non_exec = try tmp.dir.createFile(io, "bin_noexec/" ++ zig_exe_name, .{
            .permissions = .fromMode(0o644),
        });
        non_exec.close(io);

        const path_val = try gpa.print("{s}/bin_self:{s}/bin_noexec", .{ tmp_abs, tmp_abs });
        defer gpa.free(path_val);
        const empty_tc = try std.fs.path.join(gpa, &.{ tmp_abs, "tc" });
        defer gpa.free(empty_tc);

        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("PATH", path_val);
        try env_map.put("RIG_TOOLCHAIN_DIR", empty_tc);

        const resolved = try resolveLocal(gpa, io, &env_map, .any);
        try std.testing.expect(resolved == null);
    }
}

test "downloadAndInstall fetches index.json for host, installs, and satisfies subsequent resolveLocal offline" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    const host_key = formatIndexTargetKey(gpa, builtin.target.cpu.arch, builtin.target.os.tag) catch return error.SkipZigTest;
    defer gpa.free(host_key);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const tc_dir = try std.fs.path.join(gpa, &.{ tmp_abs, "tc" });
    defer gpa.free(tc_dir);

    var tar_buf: std.Io.Writer.Allocating = .init(gpa);
    defer tar_buf.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
    try tw.writeFileBytes("zig-host-0.16.1/" ++ zig_exe_name, "#!/bin/sh\necho 0.16.1\n", .{ .mode = 0o755 });
    try tar_buf.writer.splatByteAll(0, 1024);
    const tar_bytes = tar_buf.written();

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(tar_bytes, &digest, .{});
    const sha_hex = std.fmt.bytesToHex(digest, .lower);

    const index_json = try gpa.print(
        "{{\"0.16.1\":{{\"{s}\":{{\"tarball\":\"https://mirror.example/zig-0.16.1.tar\",\"shasum\":\"{s}\"}}}}}}",
        .{ host_key, &sha_hex },
    );
    defer gpa.free(index_json);

    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .ok, .body = index_json });
    try mock.pushResponse(.{ .status = .ok, .body = tar_bytes });
    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("RIG_TOOLCHAIN_DIR", tc_dir);
    try env_map.put("RIG_ZIG_INDEX_URL", "https://mirror.example/index.json");
    try env_map.put("PATH", "");

    var req = try VersionRequirement.parseSpec(gpa, "0.16.1");
    defer req.deinit(gpa);

    var installed = try downloadAndInstall(gpa, io, &fetcher, &env_map, req, null);
    defer installed.deinit(gpa);
    try std.testing.expectEqual(ResolvedZig.Source.downloaded, installed.source);
    try mock.expectDrained();

    // Subsequent local resolution finds the installed toolchain without touching the network.
    var local = (try resolveLocal(gpa, io, &env_map, req)).?;
    defer local.deinit(gpa);
    try std.testing.expectEqual(ResolvedZig.Source.rig_cache, local.source);
    try std.testing.expectEqualStrings(installed.exe_path, local.exe_path);
}

test "detectTargetZigVersion picks matching cached toolchain (preserving prerelease) and reports mismatches honestly" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);

    // Populate cache with `0.17.1-dev.42` and `0.16.0` executables.
    const dirs = [_][]const u8{ "tc/0.17.1-dev.42", "tc/0.16.0" };
    for (dirs) |d| {
        try tmp.dir.createDirPath(io, d);
        const rel = try std.fs.path.join(gpa, &.{ d, zig_exe_name });
        defer gpa.free(rel);
        const perms: Io.File.Permissions = if (builtin.target.os.tag == .windows) .default_file else .fromMode(0o755);
        var f = try tmp.dir.createFile(io, rel, .{ .permissions = perms });
        f.close(io);
    }

    const tc_dir = try std.fs.path.join(gpa, &.{ tmp_abs, "tc" });
    defer gpa.free(tc_dir);
    const empty_tc = try std.fs.path.join(gpa, &.{ tmp_abs, "empty_tc" });
    defer gpa.free(empty_tc);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("RIG_TOOLCHAIN_DIR", tc_dir);
    try env_map.put("PATH", "");

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const fallback: semver.Version = .{ .major = 0, .minor = 99, .patch = 0 };

    // 1. Project requiring `~0.17.0` finds cached `0.17.1-dev.42` with intact prerelease even when PATH is empty.
    try tmp.dir.createDirPath(io, "proj_match");
    try tmp.dir.writeFile(io, .{
        .sub_path = "proj_match/rig.zon",
        .data = ".{ .schema = 1, .zig_version = \"~0.17.0\" }\n",
    });
    var proj_match = try tmp.dir.openDir(io, "proj_match", .{});
    defer proj_match.close(io);
    const v1 = detectTargetZigVersion(gpa, arena, io, proj_match, &env_map, fallback);
    try std.testing.expectEqual(@as(usize, 17), v1.minor);
    try std.testing.expectEqual(@as(usize, 1), v1.patch);
    try std.testing.expectEqualStrings("dev.42", v1.pre.?);

    // 2. Project requiring `>=0.18.0` has no local match; must return actual local version (not `fallback`)
    //    so downstream compatibility checks report `IncompatibleZigVersion`.
    try tmp.dir.createDirPath(io, "proj_mismatch");
    try tmp.dir.writeFile(io, .{
        .sub_path = "proj_mismatch/rig.zon",
        .data = ".{ .schema = 1, .zig_version = \">=0.18.0\" }\n",
    });
    var proj_mismatch = try tmp.dir.openDir(io, "proj_mismatch", .{});
    defer proj_mismatch.close(io);
    const v2 = detectTargetZigVersion(gpa, arena, io, proj_mismatch, &env_map, fallback);
    try std.testing.expectEqual(@as(usize, 17), v2.minor);

    // 3. No local zig anywhere -> falls back cleanly.
    try env_map.put("RIG_TOOLCHAIN_DIR", empty_tc);
    const v3 = detectTargetZigVersion(gpa, arena, io, proj_mismatch, &env_map, fallback);
    try std.testing.expectEqual(@as(usize, 99), v3.minor);
}

test "listLocal sorts descending, marks the exact active zig, and formats mismatch notes" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);

    // Populate two cached versions: 0.16.0 and 0.17.1.
    const cache_vers = [_][]const u8{ "0.16.0", "0.17.1" };
    for (cache_vers) |ver| {
        const sub = try std.fs.path.join(gpa, &.{ "tc", ver });
        defer gpa.free(sub);
        try tmp.dir.createDirPath(io, sub);
        const rel = try std.fs.path.join(gpa, &.{ sub, zig_exe_name });
        defer gpa.free(rel);
        const perms: Io.File.Permissions = if (builtin.target.os.tag == .windows) .default_file else .fromMode(0o755);
        var f = try tmp.dir.createFile(io, rel, .{ .permissions = perms });
        f.close(io);
    }

    const tc_dir = try std.fs.path.join(gpa, &.{ tmp_abs, "tc" });
    defer gpa.free(tc_dir);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("RIG_TOOLCHAIN_DIR", tc_dir);
    try env_map.put("PATH", "");

    // On POSIX, add a lower-version PATH stub (0.15.2) to verify `.any` still marks system PATH active.
    if (builtin.target.os.tag != .windows) {
        try tmp.dir.createDirPath(io, "sysbin");
        var stub = try tmp.dir.createFile(io, "sysbin/zig", .{ .permissions = .fromMode(0o755) });
        defer stub.close(io);
        try stub.writeStreamingAll(io, "#!/bin/sh\necho 0.15.2\n");
        const sysbin = try std.fs.path.join(gpa, &.{ tmp_abs, "sysbin" });
        defer gpa.free(sysbin);
        try env_map.put("PATH", sysbin);
    }

    // 1. Project with `~0.16.0` selects cached `0.16.0`, sorted after `0.17.1`.
    try tmp.dir.createDirPath(io, "proj_16");
    try tmp.dir.writeFile(io, .{
        .sub_path = "proj_16/rig.zon",
        .data = ".{ .schema = 1, .zig_version = \"~0.16.0\" }\n",
    });
    var proj_16 = try tmp.dir.openDir(io, "proj_16", .{});
    defer proj_16.close(io);

    var inv1 = try listLocal(gpa, io, proj_16, &env_map);
    defer inv1.deinit(gpa);
    try std.testing.expectEqual(RequirementOrigin.rig_manifest, inv1.requirement.origin);
    try std.testing.expectEqual(@as(usize, 17), inv1.candidates[0].version.minor);
    try std.testing.expectEqual(@as(usize, 16), inv1.candidates[1].version.minor);
    try std.testing.expectEqual(@as(?usize, 1), inv1.active_index);

    const rendered1 = try inv1.format(gpa);
    defer gpa.free(rendered1);
    try std.testing.expect(std.mem.find(u8, rendered1, "requirement: ~0.16.0 (rig.zon)\n") != null);
    try std.testing.expect(std.mem.find(u8, rendered1, "* 0.16.0") != null);
    try std.testing.expect(std.mem.find(u8, rendered1, "  0.17.1") != null);

    // 2. Empty directory (`.any`) marks system PATH (0.15.2) active on POSIX, matching `rig zig`.
    try tmp.dir.createDirPath(io, "empty");
    var empty_dir = try tmp.dir.openDir(io, "empty", .{});
    defer empty_dir.close(io);
    var inv2 = try listLocal(gpa, io, empty_dir, &env_map);
    defer inv2.deinit(gpa);
    if (builtin.target.os.tag != .windows) {
        try std.testing.expectEqual(LocalCandidate.Source.system_path, inv2.candidates[inv2.active_index.?].source);
    }

    // 3. Unmatched constraint reports `active_index == null` with an actionable note (never downloads).
    try env_map.put("RIG_ZIG", ">=0.99.0");
    var inv3 = try listLocal(gpa, io, empty_dir, &env_map);
    defer inv3.deinit(gpa);
    try std.testing.expect(inv3.active_index == null);
    const rendered3 = try inv3.format(gpa);
    defer gpa.free(rendered3);
    try std.testing.expect(std.mem.find(u8, rendered3, "requirement: >=0.99.0 (RIG_ZIG)\n") != null);
    try std.testing.expect(std.mem.find(u8, rendered3, "note: no local zig matches requirement") != null);
}
