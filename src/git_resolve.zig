//! Git dependency resolution: converts `.git` specs (tag/rev/branch or SemVer range)
//! into concrete fetch URLs, reusing lock/manifest pins and converging with local `.path` peers.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");
const semver = @import("semver.zig");
const manifest_mod = @import("manifest.zig");
const fetch_mod = @import("fetch.zig");
const auth_mod = @import("auth.zig");

/// Maximum local `.path` hop depth scanned for peer-pinned Git versions.
/// Caps BFS depth on deep/cyclic local layouts while covering normal monorepos.
const max_peer_path_depth: u8 = 4;

pub const PeerRemote = struct {
    url: []const u8,
    hash: ?hash_mod.PackageHash = null,
};

pub const PeerRemoteList = struct {
    items: []const PeerRemote = &.{},
    arena_state: ?std.heap.ArenaAllocator.State = null,

    pub fn deinit(self: *PeerRemoteList, gpa: Allocator) void {
        if (self.arena_state) |s| s.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const ResolvedGitSource = struct {
    url: []u8,
    expected_hash: ?hash_mod.PackageHash = null,
};

pub const ResolveContext = struct {
    gpa: Allocator,
    io: Io,
    fetcher: ?*fetch_mod.Fetcher = null,
    auth_store: ?*const auth_mod.AuthStore = null,
    env: ?*const std.process.Environ.Map = null,

    fn resolveUrlAuth(self: *const ResolveContext, url: []const u8) auth_mod.AuthConfig {
        if (self.auth_store) |store| return store.resolveForUrl(url, self.env);
        const empty_store: auth_mod.AuthStore = .{};
        return empty_store.resolveForUrl(url, self.env);
    }
};

/// Collects remote dependencies declared inside local `.path` dependencies (up to 4 hops)
/// so `.git` + `.version` ranges can converge with peer-pinned versions and avoid diamond splits.
pub fn collectLocalPathPeerRemotes(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    rm: *const manifest_mod.RigManifest,
) Allocator.Error!PeerRemoteList {
    var has_git_version = false;
    for ([_][]const manifest_mod.DepSpec{ rm.dependencies, rm.dev_dependencies }) |list| {
        for (list) |d| {
            const eff = manifest_mod.resolveWorkspaceInheritance(rm, d) catch d;
            if (eff.source == .git and eff.source.git.ref == .version) {
                has_git_version = true;
                break;
            }
        }
    }
    if (!has_git_version) return .{};

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var queue: std.ArrayList(struct { path: []const u8, depth: u8 }) = .empty;
    defer queue.deinit(gpa);
    var seen_dirs: std.StringHashMapUnmanaged(void) = .empty;
    defer seen_dirs.deinit(gpa);
    var remotes: std.ArrayList(PeerRemote) = .empty;

    for ([_][]const manifest_mod.DepSpec{ rm.dependencies, rm.dev_dependencies }) |list| {
        for (list) |d| {
            const eff = manifest_mod.resolveWorkspaceInheritance(rm, d) catch d;
            if (eff.source == .path) {
                try queue.append(gpa, .{ .path = try arena.dupe(u8, eff.source.path), .depth = 0 });
            }
        }
    }

    var qi: usize = 0;
    while (qi < queue.items.len) : (qi += 1) {
        const entry = queue.items[qi];
        if (entry.depth >= max_peer_path_depth) continue;
        const gop = try seen_dirs.getOrPut(gpa, entry.path);
        if (gop.found_existing) continue;

        const zon_path = try std.fs.path.join(gpa, &.{ entry.path, "build.zig.zon" });
        defer gpa.free(zon_path);
        const bytes = project_dir.readFileAlloc(io, zon_path, gpa, .limited(4 * 1024 * 1024)) catch continue;
        defer gpa.free(bytes);
        var bm = zon.Manifest.parse(gpa, bytes) catch continue;
        defer bm.deinit(gpa);

        for (bm.dependencies) |dep| {
            switch (dep.source) {
                .remote => |r| {
                    try remotes.append(arena, .{
                        .url = try arena.dupe(u8, r.url),
                        .hash = r.hash,
                    });
                },
                .path => |sub_p| {
                    const joined = try std.fs.path.join(arena, &.{ entry.path, sub_p });
                    try queue.append(gpa, .{ .path = joined, .depth = entry.depth + 1 });
                },
            }
        }
    }

    return .{
        .items = try remotes.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Resolves a `GitSource` into a concrete fetch URL:
/// - Explicit `.tag`/`.rev`/`.branch`/`.default` -> `git+<url>[#<ref>]`.
/// - SemVer `.version` range:
///   1. When `!upgrade`, converges with higher matching versions pinned by local `.path` peers,
///      or keeps `existing_dep` if already pinned within `range` (zero churn, offline-safe).
///   2. Otherwise probes hosted forge or `git ls-remote --tags` and picks the newest compatible tag.
pub fn resolveGitSourceWithPeers(
    ctx: *const ResolveContext,
    g: manifest_mod.GitSource,
    existing_dep: ?zon.Dependency,
    peer_remotes: []const PeerRemote,
    upgrade: bool,
    offline: bool,
) !ResolvedGitSource {
    const gpa = ctx.gpa;
    const range_expr = switch (g.ref) {
        .version => |v| v,
        else => return .{ .url = try formatGitFetchUrl(gpa, g) },
    };

    const range = try semver.Range.parse(gpa, range_expr);
    defer range.deinit(gpa);

    if (!upgrade) {
        var existing_match: ?struct { url: []const u8, hash: ?hash_mod.PackageHash, ver: semver.Version } = null;
        if (existing_dep) |dep| {
            if (dep.source == .remote) {
                if (extractPinnedGitTagForRepo(dep.source.remote.url, g.url)) |existing_tag| {
                    if (semver.parseTagVersion(existing_tag)) |ev| {
                        if (range.matches(ev)) {
                            existing_match = .{
                                .url = dep.source.remote.url,
                                .hash = dep.source.remote.hash,
                                .ver = ev,
                            };
                        }
                    }
                }
            }
        }

        // Prefer the highest matching version pinned by local `.path` peers so the graph shares one lineage.
        var best_peer: ?struct { url: []const u8, hash: ?hash_mod.PackageHash, ver: semver.Version } = null;
        for (peer_remotes) |peer| {
            const peer_tag = extractPinnedGitTagForRepo(peer.url, g.url) orelse continue;
            const pv = semver.parseTagVersion(peer_tag) orelse continue;
            if (!range.matches(pv)) continue;
            if (best_peer == null or semver.compare(pv, best_peer.?.ver) == .gt) {
                best_peer = .{ .url = peer.url, .hash = peer.hash, .ver = pv };
            }
        }

        if (best_peer) |peer| {
            if (existing_match == null or semver.compare(peer.ver, existing_match.?.ver) == .gt) {
                return .{
                    .url = try gpa.dupe(u8, peer.url),
                    .expected_hash = peer.hash,
                };
            }
        }
        if (existing_match) |em| {
            return .{
                .url = try gpa.dupe(u8, em.url),
                .expected_hash = em.hash,
            };
        }
    }

    if (offline) return error.OfflinePackageMissing;

    const hosted = fetch_mod.parseHostedRepo(g.url);
    const tags: []fetch_mod.TagCandidate = if (hosted) |repo| blk: {
        const f = ctx.fetcher orelse return error.FetcherRequired;
        const auth = ctx.resolveUrlAuth(g.url);
        break :blk try f.probeTags(repo, auth);
    } else try fetch_mod.probeGitTags(gpa, ctx.io, g.url);
    defer {
        for (tags) |*t| t.deinit(gpa);
        gpa.free(tags);
    }

    // `tags` is sorted ascending by SemVer: pick newest compatible release.
    var chosen_tag: ?[]const u8 = null;
    var idx = tags.len;
    while (idx > 0) {
        idx -= 1;
        if (range.matches(tags[idx].version)) {
            chosen_tag = tags[idx].tag;
            break;
        }
    }

    const tag = chosen_tag orelse return error.UnsatisfiableDependencies;
    if (hosted) |repo| {
        return .{ .url = try repo.archiveUrl(gpa, tag) };
    }
    return .{ .url = try formatGitFetchUrl(gpa, .{ .url = g.url, .ref = .{ .tag = tag } }) };
}

pub fn formatGitFetchUrl(gpa: Allocator, g: manifest_mod.GitSource) Allocator.Error![]u8 {
    const base = if (std.mem.startsWith(u8, g.url, "git+")) g.url else try gpa.print("git+{s}", .{g.url});
    defer if (!std.mem.startsWith(u8, g.url, "git+")) gpa.free(base);

    const selector: ?[]const u8 = switch (g.ref) {
        .default, .version => null,
        .tag => |t| t,
        .rev => |r| r,
        .branch => |b| b,
    };
    if (selector) |sel| {
        return gpa.print("{s}#{s}", .{ base, sel });
    }
    return gpa.dupe(u8, base);
}

fn extractPinnedGitTagForRepo(existing_url: []const u8, git_repo_url: []const u8) ?[]const u8 {
    if (fetch_mod.parseHostedRepo(existing_url)) |er| {
        if (fetch_mod.parseHostedRepo(git_repo_url)) |gr| {
            if (er.host == gr.host and std.mem.eql(u8, er.owner, gr.owner) and std.mem.eql(u8, er.repo, gr.repo)) {
                return er.current_tag;
            }
        }
    }
    const clean_existing = if (std.mem.startsWith(u8, existing_url, "git+")) existing_url[4..] else return null;
    const clean_repo = if (std.mem.startsWith(u8, git_repo_url, "git+")) git_repo_url[4..] else git_repo_url;
    const hash_pos = std.mem.findScalar(u8, clean_existing, '#') orelse return null;
    if (std.mem.eql(u8, clean_existing[0..hash_pos], clean_repo)) {
        return clean_existing[hash_pos + 1 ..];
    }
    return null;
}

test "resolveGitSourceWithPeers selects newest compatible, preserves pins, and converges with local path peers" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const zio = @import("zio");
    const kite = @import("kite");

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();
    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();

    const tags_json =
        \\[{"name":"v0.19.0"},{"name":"v0.20.0"},{"name":"v0.20.3"},{"name":"v0.21.0-alpha.1"}]
    ;
    try mock.pushResponse(.{ .status = .ok, .body = tags_json });
    try mock.pushResponse(.{ .status = .ok, .body = tags_json });
    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    const ctx: ResolveContext = .{
        .gpa = gpa,
        .io = io,
        .fetcher = &fetcher,
    };

    const g: manifest_mod.GitSource = .{
        .url = "https://github.com/org/lib",
        .ref = .{ .version = "^0.20.0" },
    };

    // Fresh unpinned resolution selects newest compatible tag (`v0.20.3`, skipping prerelease).
    const fresh = try resolveGitSourceWithPeers(&ctx, g, null, &.{}, false, false);
    defer gpa.free(fresh.url);
    try std.testing.expectEqualStrings("https://github.com/org/lib/archive/refs/tags/v0.20.3.tar.gz", fresh.url);

    // Offline reuse of existing matching pin (`v0.20.0`) requires zero HTTP calls.
    const older_url = "https://github.com/org/lib/archive/refs/tags/v0.20.0.tar.gz";
    const existing: zon.Dependency = .{
        .name = "lib",
        .source = .{ .remote = .{ .url = older_url } },
    };
    const pinned = try resolveGitSourceWithPeers(&ctx, g, existing, &.{}, false, true);
    defer gpa.free(pinned.url);
    try std.testing.expectEqualStrings(older_url, pinned.url);

    // Explicit upgrade moves existing pin (`v0.20.0`) to newest compatible (`v0.20.3`).
    const upg = try resolveGitSourceWithPeers(&ctx, g, existing, &.{}, true, false);
    defer gpa.free(upg.url);
    try std.testing.expectEqualStrings("https://github.com/org/lib/archive/refs/tags/v0.20.3.tar.gz", upg.url);

    // Local `.path` peer convergence: if peer pins `v0.20.1` within `^0.20.0`, both fresh and
    // older-pinned roots converge to `v0.20.1` offline.
    const peer_url = "https://github.com/org/lib/archive/refs/tags/v0.20.1.tar.gz";
    const peers: []const PeerRemote = &.{.{ .url = peer_url }};
    const converged_fresh = try resolveGitSourceWithPeers(&ctx, g, null, peers, false, true);
    defer gpa.free(converged_fresh.url);
    try std.testing.expectEqualStrings(peer_url, converged_fresh.url);

    const converged_heal = try resolveGitSourceWithPeers(&ctx, g, existing, peers, false, true);
    defer gpa.free(converged_heal.url);
    try std.testing.expectEqualStrings(peer_url, converged_heal.url);

    try mock.expectDrained();
}
