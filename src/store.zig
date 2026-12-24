//! Local `zig-pkg/` and Zig global cache store manager.
//!
//! Invariants:
//! 1. Packages are streamed, safely extracted (blocking symlink escapes and decompression bombs
//!    during streaming), and hash-verified in a unique staging dir before atomic rename to `zig-pkg/<hash>/`.
//! 2. Original `zig-pkg/<hash>/` directories are never mutated in place.
//! 3. `prune` refuses to delete anything when any reachable dependency edge (remote or `.path`) is unresolved.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zio = @import("zio");
const fs_util = @import("fs_util.zig");
const archive = @import("archive.zig");
const hash_mod = @import("hash.zig");
const zon = @import("zon.zig");
const graph_mod = @import("graph.zig");
const fetch_mod = @import("fetch.zig");
const patch_mod = @import("patch.zig");

pub const max_unpacked_package_bytes = archive.max_unpacked_package_bytes;
pub const ArchiveFormat = archive.ArchiveFormat;
pub const verifyArchiveFile = archive.verifyArchiveFile;
pub const extractArchiveFile = archive.extractArchiveFile;
pub const extractArchiveFileWithLimit = archive.extractArchiveFileWithLimit;
pub const detectArchiveFormat = archive.detectArchiveFormat;
pub const computePackageDirHash = archive.computePackageDirHash;

/// Discovers Zig's standard global cache directory:
/// `ZIG_GLOBAL_CACHE_DIR` -> `$XDG_CACHE_HOME/zig` -> `$HOME/.cache/zig` (or `%LOCALAPPDATA%/zig`).
pub fn discoverGlobalCacheDir(gpa: Allocator, env: *const std.process.Environ.Map) Allocator.Error!?[]u8 {
    if (env.get("ZIG_GLOBAL_CACHE_DIR")) |dir| {
        if (dir.len > 0) return try gpa.dupe(u8, dir);
    }
    if (env.get("XDG_CACHE_HOME")) |xdg| {
        if (xdg.len > 0) return try std.fs.path.join(gpa, &.{ xdg, "zig" });
    }
    if (builtin.target.os.tag == .windows) {
        if (env.get("LOCALAPPDATA")) |local_app| {
            if (local_app.len > 0) return try std.fs.path.join(gpa, &.{ local_app, "zig" });
        }
    } else {
        if (env.get("HOME")) |home| {
            if (home.len > 0) return try std.fs.path.join(gpa, &.{ home, ".cache", "zig" });
        }
    }
    return null;
}

pub const Store = struct {
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    pkg_dir_name: []const u8 = "zig-pkg",
    global_cache_dir: ?[]const u8 = null,

    pub const PruneReport = struct {
        removed: [][]u8,
        kept: usize,

        pub fn deinit(self: *PruneReport, gpa: Allocator) void {
            for (self.removed) |s| gpa.free(s);
            gpa.free(self.removed);
            self.* = undefined;
        }
    };

    pub const VerifyFailure = struct {
        expected_hash: []u8,
        actual_hash: ?[]u8,
        reason: []const u8,
    };

    pub const VerifyReport = struct {
        verified: usize,
        failures: []VerifyFailure,

        pub fn deinit(self: *VerifyReport, gpa: Allocator) void {
            for (self.failures) |f| {
                gpa.free(f.expected_hash);
                if (f.actual_hash) |a| gpa.free(a);
            }
            gpa.free(self.failures);
            self.* = undefined;
        }
    };

    pub const MaterializedPackage = struct {
        computed_hash: hash_mod.PackageHash,
        pkg_subpath: []u8,
        from_cache: bool,

        pub fn deinit(self: *MaterializedPackage, gpa: Allocator) void {
            gpa.free(self.pkg_subpath);
            self.* = undefined;
        }
    };

    pub const VendorOptions = struct {
        include_lazy: bool = false,
        offline: bool = false,
        max_concurrency: usize = 8,
        fetch_opts: fetch_mod.FetchOptions = .{},
    };

    /// Builds a `graph.Graph` from `root_manifest_path`, resolving local `zig-pkg/` and `.path` deps.
    pub fn loadGraph(self: *Store, root_manifest_path: []const u8) !graph_mod.Graph {
        const root_bytes = try self.project_dir.readFileAlloc(self.io, root_manifest_path, self.gpa, .limited(10 * 1024 * 1024));
        defer self.gpa.free(root_bytes);

        var root_man = try zon.Manifest.parse(self.gpa, root_bytes);
        defer root_man.deinit(self.gpa);

        const root_rel_dir = std.fs.path.dirname(root_manifest_path) orelse ".";
        const root_abs = try self.project_dir.realPathFileAlloc(self.io, root_rel_dir, self.gpa);
        defer self.gpa.free(root_abs);

        var ctx: FsLoaderCtx = .{
            .store = self,
            .gpa = self.gpa,
        };
        const root_pkg: graph_mod.LoadedPackage = .{
            .name = root_man.name,
            .version = root_man.version_raw,
            .fingerprint = root_man.fingerprint,
            .minimum_zig_version = root_man.minimum_zig_version_raw,
            .pkg_dir = root_abs,
            .size_bytes = 0,
            .dependencies = root_man.dependencies,
        };
        return graph_mod.Graph.build(self.gpa, root_pkg, root_abs, .{
            .ctx = &ctx,
            .loadByHashFn = FsLoaderCtx.loadByHash,
            .loadByPathFn = FsLoaderCtx.loadByPath,
        });
    }

    /// Ensures `expected_hash` exists in `zig-pkg/<expected_hash>/` via:
    /// `zig-pkg/` hit -> `$ZIG_GLOBAL_CACHE_DIR/p/<hash>.tar.gz` -> `git+` / streamed HTTP fetch.
    pub fn ensurePackage(
        self: *Store,
        fetcher: ?*fetch_mod.Fetcher,
        url: []const u8,
        expected_hash: ?hash_mod.PackageHash,
        fetch_opts: fetch_mod.FetchOptions,
    ) !MaterializedPackage {
        return self.ensurePackageOpts(fetcher, url, expected_hash, fetch_opts, false);
    }

    pub fn ensurePackageOpts(
        self: *Store,
        fetcher: ?*fetch_mod.Fetcher,
        url: []const u8,
        expected_hash: ?hash_mod.PackageHash,
        fetch_opts: fetch_mod.FetchOptions,
        offline: bool,
    ) !MaterializedPackage {
        try self.project_dir.createDirPath(self.io, self.pkg_dir_name);

        if (expected_hash) |eh| {
            const target_rel = try self.gpa.print("{s}/{s}", .{ self.pkg_dir_name, eh.slice() });
            if (self.dirExists(target_rel)) {
                return .{
                    .computed_hash = eh,
                    .pkg_subpath = target_rel,
                    .from_cache = true,
                };
            }
            self.gpa.free(target_rel);

            if (self.global_cache_dir) |gcache| {
                const cache_tgz = try self.gpa.print("{s}/p/{s}.tar.gz", .{ gcache, eh.slice() });
                defer self.gpa.free(cache_tgz);
                if (Io.Dir.cwd().openFile(self.io, cache_tgz, .{})) |cache_file| {
                    cache_file.close(self.io);
                    if (self.materializeArchiveAtPath(Io.Dir.cwd(), cache_tgz, cache_tgz, eh, false)) |mat| {
                        return mat;
                    } else |err| {
                        if (err == error.OutOfMemory) return err;
                    }
                } else |_| {}
            }
        }

        if (offline) return error.OfflinePackageMissing;

        if (std.mem.startsWith(u8, url, "git+")) {
            return self.materializeGitUrl(url, expected_hash);
        }

        const f = fetcher orelse return error.FetcherRequired;
        var opts = fetch_opts;
        if (expected_hash) |*eh| opts.expected_hash = eh.slice();

        try self.project_dir.createDirPath(self.io, ".zig-cache/rig/stage");
        const tok = fs_util.nextTempToken(self.io);
        const dl_rel = try self.gpa.print(".zig-cache/rig/stage/dl-{x}-{d}.pkg", .{ tok.nonce, tok.seq });
        defer {
            self.project_dir.deleteFile(self.io, dl_rel) catch {};
            self.gpa.free(dl_rel);
        }

        const served_from = try f.downloadToFile(self.io, self.project_dir, dl_rel, url, opts);
        defer self.gpa.free(served_from);

        return self.materializeArchiveAtPath(self.project_dir, dl_rel, served_from, expected_hash, true);
    }

    /// Extracts an in-memory archive (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.zip`, `.tar`), verifies hash,
    /// and atomically commits into `zig-pkg/<hash>/`.
    pub fn materializeArchiveBytes(
        self: *Store,
        archive_bytes: []const u8,
        expected_hash: ?hash_mod.PackageHash,
    ) !MaterializedPackage {
        try self.project_dir.createDirPath(self.io, ".zig-cache/rig/stage");
        const tok = fs_util.nextTempToken(self.io);
        const tmp_rel = try self.gpa.print(".zig-cache/rig/stage/mem-{x}-{d}.pkg", .{ tok.nonce, tok.seq });
        defer {
            self.project_dir.deleteFile(self.io, tmp_rel) catch {};
            self.gpa.free(tmp_rel);
        }
        try self.project_dir.writeFile(self.io, .{ .sub_path = tmp_rel, .data = archive_bytes });
        return self.materializeArchiveAtPath(self.project_dir, tmp_rel, tmp_rel, expected_hash, true);
    }

    /// Clones a `git+http(s)://...[#ref]` repository into staging, removes `.git`, verifies hash, and commits.
    pub fn materializeGitUrl(
        self: *Store,
        git_url: []const u8,
        expected_hash: ?hash_mod.PackageHash,
    ) !MaterializedPackage {
        const clean = if (std.mem.startsWith(u8, git_url, "git+")) git_url[4..] else git_url;
        const hash_pos = std.mem.findScalar(u8, clean, '#');
        const repo_url = if (hash_pos) |i| clean[0..i] else clean;
        const rev_opt = if (hash_pos) |i| clean[i + 1 ..] else null;

        try fetch_mod.validateGitRepoUrl(repo_url);
        const target_ref = rev_opt orelse "HEAD";
        try fetch_mod.validateGitRef(target_ref);

        try self.project_dir.createDirPath(self.io, ".zig-cache/rig/stage");
        try self.project_dir.createDirPath(self.io, self.pkg_dir_name);

        const tok = fs_util.nextTempToken(self.io);
        const stage_rel = try self.gpa.print(".zig-cache/rig/stage/git-{x}-{d}", .{ tok.nonce, tok.seq });
        defer self.gpa.free(stage_rel);

        self.project_dir.deleteTree(self.io, stage_rel) catch {};
        try self.project_dir.createDirPath(self.io, stage_rel);
        errdefer self.project_dir.deleteTree(self.io, stage_rel) catch {};

        const stage_abs = try self.project_dir.realPathFileAlloc(self.io, stage_rel, self.gpa);
        defer self.gpa.free(stage_abs);

        const clone_res = try std.process.run(self.gpa, self.io, .{
            .argv = &.{ "git", "-c", "credential.interactive=never", "clone", "--quiet", "--no-checkout", "--", repo_url, stage_abs },
        });
        defer self.gpa.free(clone_res.stdout);
        defer self.gpa.free(clone_res.stderr);
        if (clone_res.term != .exited or clone_res.term.exited != 0) return error.GitCloneFailed;

        const co_res = try std.process.run(self.gpa, self.io, .{
            .argv = &.{ "git", "-C", stage_abs, "checkout", "--quiet", target_ref, "--" },
        });
        defer self.gpa.free(co_res.stdout);
        defer self.gpa.free(co_res.stderr);
        if (co_res.term != .exited or co_res.term.exited != 0) return error.GitCheckoutFailed;

        // Strip `.git` before hashing to match Zig's content-addressed git fetch semantics.
        const git_meta = try std.fs.path.join(self.gpa, &.{ stage_rel, ".git" });
        defer self.gpa.free(git_meta);
        self.project_dir.deleteTree(self.io, git_meta) catch {};

        return self.finalizeStagedPackage(stage_rel, stage_rel, expected_hash);
    }

    fn materializeArchiveAtPath(
        self: *Store,
        archive_dir: Io.Dir,
        archive_rel: []const u8,
        url_hint: []const u8,
        expected_hash: ?hash_mod.PackageHash,
        write_global_cache: bool,
    ) !MaterializedPackage {
        try self.project_dir.createDirPath(self.io, ".zig-cache/rig/stage");
        try self.project_dir.createDirPath(self.io, self.pkg_dir_name);

        const tok = fs_util.nextTempToken(self.io);
        const stage_rel = try self.gpa.print(".zig-cache/rig/stage/s-{x}-{d}", .{ tok.nonce, tok.seq });
        defer self.gpa.free(stage_rel);

        self.project_dir.deleteTree(self.io, stage_rel) catch {};
        try self.project_dir.createDirPath(self.io, stage_rel);
        errdefer self.project_dir.deleteTree(self.io, stage_rel) catch {};

        const format = blk: {
            var stage_dir = try self.project_dir.openDir(self.io, stage_rel, .{ .iterate = true });
            defer stage_dir.close(self.io);
            break :blk try archive.extractArchiveFile(self.gpa, self.io, archive_dir, archive_rel, url_hint, stage_dir);
        };

        const pkg_root_rel = try archive.findUnpackedPackageRoot(self.gpa, self.io, self.project_dir, stage_rel);
        defer self.gpa.free(pkg_root_rel);

        const mat = try self.finalizeStagedPackage(stage_rel, pkg_root_rel, expected_hash);

        // Write verified `.tar.gz` back into Zig's global cache so future projects reuse it.
        if (write_global_cache and format == .tar_gz) {
            if (self.global_cache_dir) |gcache| {
                self.writeBackGlobalCache(gcache, mat.computed_hash.slice(), archive_dir, archive_rel);
            }
        }
        return mat;
    }

    fn finalizeStagedPackage(
        self: *Store,
        stage_rel: []const u8,
        pkg_root_rel: []const u8,
        expected_hash: ?hash_mod.PackageHash,
    ) !MaterializedPackage {
        // Close `pkg_dir` before renaming/deleting `stage_rel` so Windows directory handles are never held open.
        const computed = blk: {
            var pkg_dir = try self.project_dir.openDir(self.io, pkg_root_rel, .{ .iterate = true });
            defer pkg_dir.close(self.io);
            try archive.verifyTreeSymlinksWithinRoot(self.gpa, self.io, pkg_dir);
            break :blk try archive.computeAndPruneExcluded(self.gpa, self.io, pkg_dir);
        };
        if (expected_hash) |eh| {
            if (!computed.eql(&eh)) return error.HashMismatch;
        }

        const dest_rel = try self.gpa.print("{s}/{s}", .{ self.pkg_dir_name, computed.slice() });
        errdefer self.gpa.free(dest_rel);

        if (self.dirExists(dest_rel)) {
            self.project_dir.deleteTree(self.io, stage_rel) catch {};
            return .{
                .computed_hash = computed,
                .pkg_subpath = dest_rel,
                .from_cache = true,
            };
        }

        Io.Dir.rename(self.project_dir, pkg_root_rel, self.project_dir, dest_rel, self.io) catch |err| switch (err) {
            error.DirNotEmpty => {},
            error.AccessDenied => if (!self.dirExists(dest_rel)) return err,
            else => return err,
        };
        self.project_dir.deleteTree(self.io, stage_rel) catch {};

        return .{
            .computed_hash = computed,
            .pkg_subpath = dest_rel,
            .from_cache = false,
        };
    }

    fn writeBackGlobalCache(self: *Store, gcache: []const u8, hash_slice: []const u8, src_dir: Io.Dir, src_rel: []const u8) void {
        const p_dir_path = std.fs.path.join(self.gpa, &.{ gcache, "p" }) catch return;
        defer self.gpa.free(p_dir_path);
        Io.Dir.cwd().createDirPath(self.io, p_dir_path) catch return;

        var p_dir = Io.Dir.cwd().openDir(self.io, p_dir_path, .{}) catch return;
        defer p_dir.close(self.io);

        const dst_name = self.gpa.print("{s}.tar.gz", .{hash_slice}) catch return;
        defer self.gpa.free(dst_name);
        if (p_dir.openFile(self.io, dst_name, .{})) |existing| {
            existing.close(self.io);
            return;
        } else |_| {}

        const tok = fs_util.nextTempToken(self.io);
        const tmp_name = self.gpa.print(".tmp-{x}-{d}-{s}", .{ tok.nonce, tok.seq, dst_name }) catch return;
        defer self.gpa.free(tmp_name);

        Io.Dir.copyFile(src_dir, src_rel, p_dir, tmp_name, self.io, .{}) catch return;
        Io.Dir.rename(p_dir, tmp_name, p_dir, dst_name, self.io) catch {
            p_dir.deleteFile(self.io, tmp_name) catch {};
        };
    }

    /// Recursively materializes the dependency tree into `pkg_dir_name` using bounded concurrent BFS waves.
    pub fn vendor(
        self: *Store,
        fetcher: ?*fetch_mod.Fetcher,
        include_lazy: bool,
        fetch_opts: fetch_mod.FetchOptions,
    ) !usize {
        return self.vendorRoots(&.{"."}, fetcher, .{
            .include_lazy = include_lazy,
            .fetch_opts = fetch_opts,
        });
    }

    /// Materializes dependencies for one or more project/workspace member directories concurrently.
    pub fn vendorRoots(
        self: *Store,
        root_dirs: []const []const u8,
        fetcher: ?*fetch_mod.Fetcher,
        opts: VendorOptions,
    ) !usize {
        var visited_dirs: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var it = visited_dirs.keyIterator();
            while (it.next()) |k| self.gpa.free(k.*);
            visited_dirs.deinit(self.gpa);
        }
        var visited_remotes: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var it = visited_remotes.keyIterator();
            while (it.next()) |k| self.gpa.free(k.*);
            visited_remotes.deinit(self.gpa);
        }

        var dir_queue: std.ArrayList([]u8) = .empty;
        defer {
            for (dir_queue.items) |d| self.gpa.free(d);
            dir_queue.deinit(self.gpa);
        }
        for (root_dirs) |rd| {
            try dir_queue.append(self.gpa, try self.gpa.dupe(u8, rd));
        }

        const RemoteTask = struct {
            url: []u8,
            hash: ?hash_mod.PackageHash,
            result: ?MaterializedPackage = null,
            err: ?anyerror = null,
        };

        var total_fetched: usize = 0;
        var wave_cursor: usize = 0;

        while (wave_cursor < dir_queue.items.len) {
            var pending: std.ArrayList(RemoteTask) = .empty;
            defer {
                for (pending.items) |*t| {
                    self.gpa.free(t.url);
                    if (t.result) |*m| m.deinit(self.gpa);
                }
                pending.deinit(self.gpa);
            }

            while (wave_cursor < dir_queue.items.len) : (wave_cursor += 1) {
                const dir_rel = dir_queue.items[wave_cursor];
                // `realPathFileAlloc` allocates `[:0]u8`; normalize to plain `[]u8` before storing in `visited_dirs`.
                const canon: []u8 = blk: {
                    if (self.project_dir.realPathFileAlloc(self.io, dir_rel, self.gpa)) |r| {
                        defer self.gpa.free(r);
                        break :blk try self.gpa.dupe(u8, r);
                    } else |_| {
                        break :blk try self.gpa.dupe(u8, dir_rel);
                    }
                };
                if (visited_dirs.contains(canon)) {
                    self.gpa.free(canon);
                    continue;
                }
                try visited_dirs.put(self.gpa, canon, {});

                const man_path = if (std.mem.eql(u8, dir_rel, "."))
                    try self.gpa.dupe(u8, "build.zig.zon")
                else
                    try self.gpa.print("{s}/build.zig.zon", .{dir_rel});
                defer self.gpa.free(man_path);

                const bytes = self.project_dir.readFileAlloc(self.io, man_path, self.gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
                    error.FileNotFound => continue,
                    else => return err,
                };
                defer self.gpa.free(bytes);

                var man = try zon.Manifest.parse(self.gpa, bytes);
                defer man.deinit(self.gpa);

                for (man.dependencies) |dep| {
                    if (dep.lazy and !opts.include_lazy) continue;
                    switch (dep.source) {
                        .remote => |r| {
                            const key = if (r.hash) |*h| h.slice() else r.url;
                            if (visited_remotes.contains(key)) continue;
                            try visited_remotes.put(self.gpa, try self.gpa.dupe(u8, key), {});
                            try pending.append(self.gpa, .{
                                .url = try self.gpa.dupe(u8, r.url),
                                .hash = r.hash,
                            });
                        },
                        .path => |rel| {
                            const next_rel = try std.fs.path.join(self.gpa, &.{ dir_rel, rel });
                            try dir_queue.append(self.gpa, next_rel);
                        },
                    }
                }
            }

            if (pending.items.len == 0) break;

            if (pending.items.len > 1 and fetcher != null and !opts.offline and opts.max_concurrency > 1) {
                var sem: zio.Semaphore = .{ .permits = @max(opts.max_concurrency, 1) };
                var group: zio.Group = .init;
                defer group.cancel();

                const Worker = struct {
                    fn run(
                        s: *Store,
                        f: ?*fetch_mod.Fetcher,
                        fopts: fetch_mod.FetchOptions,
                        off: bool,
                        semaphore: *zio.Semaphore,
                        task: *RemoteTask,
                    ) void {
                        semaphore.waitUncancelable();
                        defer semaphore.post();
                        if (s.ensurePackageOpts(f, task.url, task.hash, fopts, off)) |mat| {
                            task.result = mat;
                        } else |e| {
                            task.err = e;
                        }
                    }
                };

                for (pending.items) |*task| {
                    try group.spawn(Worker.run, .{ self, fetcher, opts.fetch_opts, opts.offline, &sem, task });
                }
                try group.wait();
            } else {
                for (pending.items) |*task| {
                    if (self.ensurePackageOpts(fetcher, task.url, task.hash, opts.fetch_opts, opts.offline)) |mat| {
                        task.result = mat;
                    } else |e| {
                        task.err = e;
                    }
                }
            }

            for (pending.items) |*task| {
                if (task.err) |e| return e;
                const mat = task.result.?;
                if (!mat.from_cache) total_fetched += 1;
                try dir_queue.append(self.gpa, try self.gpa.dupe(u8, mat.pkg_subpath));
            }
        }

        return total_fetched;
    }

    /// Creates a self-contained offline vendor directory (`zig build --system <out_dir>`) that bakes in
    /// any forks under `.zig-cache/rig/forks/` with recomputed hashes.
    /// Non-destructive: writes the remapped manifest to `<out_dir_name>/build.zig.zon.standalone`
    /// without mutating the project's live `build.zig.zon`.
    pub fn vendorStandalone(
        self: *Store,
        out_dir_name: []const u8,
        root_manifest_path: []const u8,
    ) !usize {
        const forks = try patch_mod.collectForkPaths(self.gpa, self.io, self.project_dir);
        defer {
            for (forks) |f| self.gpa.free(f);
            self.gpa.free(forks);
        }

        try self.project_dir.createDirPath(self.io, out_dir_name);
        var src_pkg = self.project_dir.openDir(self.io, self.pkg_dir_name, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return 0,
            else => return err,
        };
        defer src_pkg.close(self.io);
        var dst_pkg = try self.project_dir.openDir(self.io, out_dir_name, .{ .iterate = true });
        defer dst_pkg.close(self.io);

        var copied: usize = 0;
        var it = src_pkg.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .directory) continue;
            var sub_src = try src_pkg.openDir(self.io, entry.name, .{ .iterate = true });
            defer sub_src.close(self.io);
            try dst_pkg.createDirPath(self.io, entry.name);
            var sub_dst = try dst_pkg.openDir(self.io, entry.name, .{ .iterate = true });
            defer sub_dst.close(self.io);
            try fs_util.copyDirRecursive(self.gpa, self.io, sub_src, sub_dst);
            copied += 1;
        }

        if (forks.len == 0) return copied;

        var remap: std.StringHashMapUnmanaged([]u8) = .empty;
        defer {
            var mit = remap.iterator();
            while (mit.next()) |e| {
                self.gpa.free(e.key_ptr.*);
                self.gpa.free(e.value_ptr.*);
            }
            remap.deinit(self.gpa);
        }

        for (forks) |fork_rel| {
            var fork_dir = try self.project_dir.openDir(self.io, fork_rel, .{ .iterate = true });
            defer fork_dir.close(self.io);
            const new_hash = try archive.computePackageDirHash(self.gpa, self.io, fork_dir);
            const fork_name = std.fs.path.basename(fork_rel);

            try dst_pkg.createDirPath(self.io, new_hash.slice());
            var new_dst = try dst_pkg.openDir(self.io, new_hash.slice(), .{ .iterate = true });
            defer new_dst.close(self.io);
            try fs_util.copyDirRecursive(self.gpa, self.io, fork_dir, new_dst);
            const k_dup = try self.gpa.dupe(u8, fork_name);
            errdefer self.gpa.free(k_dup);
            const v_dup = try self.gpa.dupe(u8, new_hash.slice());
            errdefer self.gpa.free(v_dup);
            try remap.put(self.gpa, k_dup, v_dup);
            copied += 1;
        }

        const root_bytes = try self.project_dir.readFileAlloc(self.io, root_manifest_path, self.gpa, .limited(10 * 1024 * 1024));
        var updated_root = root_bytes;
        defer self.gpa.free(updated_root);

        var mit = remap.iterator();
        while (mit.next()) |entry| {
            if (zon.editDependency(self.gpa, updated_root, entry.key_ptr.*, .{ .hash = entry.value_ptr.* })) |next| {
                self.gpa.free(updated_root);
                updated_root = next;
            } else |_| {}
        }
        try zon.atomicWriteFile(self.gpa, self.io, dst_pkg, "build.zig.zon.standalone", updated_root);
        return copied;
    }

    /// Re-hashes every materialized `<hash>` directory in `zig-pkg/` and reports any integrity mismatch.
    pub fn verify(self: *Store) !VerifyReport {
        var pkg_dir = self.project_dir.openDir(self.io, self.pkg_dir_name, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return .{ .verified = 0, .failures = try self.gpa.alloc(VerifyFailure, 0) },
            else => return err,
        };
        defer pkg_dir.close(self.io);

        var failures: std.ArrayList(VerifyFailure) = .empty;
        errdefer {
            for (failures.items) |f| {
                self.gpa.free(f.expected_hash);
                if (f.actual_hash) |a| self.gpa.free(a);
            }
            failures.deinit(self.gpa);
        }
        var verified: usize = 0;

        var it = pkg_dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .directory) continue;
            const expected = hash_mod.PackageHash.parse(entry.name) catch continue;

            var sub = pkg_dir.openDir(self.io, entry.name, .{ .iterate = true }) catch {
                const exp_dup = try self.gpa.dupe(u8, entry.name);
                errdefer self.gpa.free(exp_dup);
                try failures.append(self.gpa, .{
                    .expected_hash = exp_dup,
                    .actual_hash = null,
                    .reason = "cannot open package directory",
                });
                continue;
            };
            defer sub.close(self.io);

            const actual = archive.computePackageDirHash(self.gpa, self.io, sub) catch {
                const exp_dup = try self.gpa.dupe(u8, entry.name);
                errdefer self.gpa.free(exp_dup);
                try failures.append(self.gpa, .{
                    .expected_hash = exp_dup,
                    .actual_hash = null,
                    .reason = "manifest or file read error during verification",
                });
                continue;
            };
            if (!actual.eql(&expected)) {
                const exp_dup = try self.gpa.dupe(u8, entry.name);
                errdefer self.gpa.free(exp_dup);
                const act_dup = try self.gpa.dupe(u8, actual.slice());
                errdefer self.gpa.free(act_dup);
                try failures.append(self.gpa, .{
                    .expected_hash = exp_dup,
                    .actual_hash = act_dup,
                    .reason = "directory contents do not match Zig package hash",
                });
            } else {
                verified += 1;
            }
        }

        return .{
            .verified = verified,
            .failures = try failures.toOwnedSlice(self.gpa),
        };
    }

    /// Removes orphan `<hash>` directories from `zig-pkg/` not referenced by `manifest_paths`.
    /// Refuses to prune if any reachable edge (remote or `.path`) is unresolved.
    pub fn pruneWithRoots(self: *Store, manifest_paths: []const []const u8, include_lazy: bool, dry_run: bool) !PruneReport {
        var keep_set: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var it = keep_set.keyIterator();
            while (it.next()) |k| self.gpa.free(k.*);
            keep_set.deinit(self.gpa);
        }

        for (manifest_paths) |mpath| {
            var g = try self.loadGraph(mpath);
            defer g.deinit(self.gpa);

            for (g.nodes) |node| {
                if (!include_lazy and !node.eager_reachable) continue;
                for (node.edges) |e| {
                    if (!include_lazy and e.lazy) continue;
                    // Missing remote OR path edges can hide transitive dependencies: refuse to prune.
                    if (e.status == .missing) return error.IncompleteDependencyGraph;
                }
            }

            const reachable = try g.reachableHashes(self.gpa, include_lazy);
            defer self.gpa.free(reachable);
            for (reachable) |h| {
                if (!keep_set.contains(h)) {
                    const h_dup = try self.gpa.dupe(u8, h);
                    errdefer self.gpa.free(h_dup);
                    try keep_set.put(self.gpa, h_dup, {});
                }
            }
        }

        var pkg_dir = self.project_dir.openDir(self.io, self.pkg_dir_name, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return .{ .removed = try self.gpa.alloc([]u8, 0), .kept = 0 },
            else => return err,
        };
        defer pkg_dir.close(self.io);

        var removed: std.ArrayList([]u8) = .empty;
        errdefer {
            for (removed.items) |s| self.gpa.free(s);
            removed.deinit(self.gpa);
        }
        var kept: usize = 0;

        var it = pkg_dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .directory) continue;
            _ = hash_mod.PackageHash.parse(entry.name) catch continue;

            if (keep_set.contains(entry.name)) {
                kept += 1;
                continue;
            }
            if (!dry_run) {
                try pkg_dir.deleteTree(self.io, entry.name);
            }
            const rem_dup = try self.gpa.dupe(u8, entry.name);
            errdefer self.gpa.free(rem_dup);
            try removed.append(self.gpa, rem_dup);
        }

        return .{
            .removed = try removed.toOwnedSlice(self.gpa),
            .kept = kept,
        };
    }

    pub fn prune(self: *Store, include_lazy: bool, dry_run: bool) !PruneReport {
        return self.pruneWithRoots(&.{"build.zig.zon"}, include_lazy, dry_run);
    }

    fn dirExists(self: *Store, sub_path: []const u8) bool {
        var d = self.project_dir.openDir(self.io, sub_path, .{}) catch return false;
        d.close(self.io);
        return true;
    }

    const FsLoaderCtx = struct {
        store: *Store,
        gpa: Allocator,

        fn loadByHash(ctx_ptr: *anyopaque, arena: Allocator, ph: hash_mod.PackageHash) anyerror!?graph_mod.LoadedPackage {
            const self: *FsLoaderCtx = @ptrCast(@alignCast(ctx_ptr));
            const pkg_rel = try arena.print("{s}/{s}", .{ self.store.pkg_dir_name, ph.slice() });
            const man_path = try arena.print("{s}/build.zig.zon", .{pkg_rel});
            const bytes = self.store.project_dir.readFileAlloc(self.store.io, man_path, self.gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return err,
            };
            defer self.gpa.free(bytes);

            var man = try zon.Manifest.parse(self.gpa, bytes);
            defer man.deinit(self.gpa);

            const canonical = self.store.project_dir.realPathFileAlloc(self.store.io, pkg_rel, arena) catch null;
            return try cloneManifestToLoaded(arena, &man, canonical, ph.decompressedSize());
        }

        fn loadByPath(ctx_ptr: *anyopaque, arena: Allocator, parent_path: []const u8, rel_path: []const u8) anyerror!?graph_mod.Loader.PathResolution {
            const self: *FsLoaderCtx = @ptrCast(@alignCast(ctx_ptr));
            const joined = try std.fs.path.join(arena, &.{ parent_path, rel_path });
            const canonical = Io.Dir.cwd().realPathFileAlloc(self.store.io, joined, arena) catch return null;
            const man_path = try std.fs.path.join(arena, &.{ canonical, "build.zig.zon" });

            const bytes = Io.Dir.cwd().readFileAlloc(self.store.io, man_path, self.gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return err,
            };
            defer self.gpa.free(bytes);

            var man = try zon.Manifest.parse(self.gpa, bytes);
            defer man.deinit(self.gpa);

            return .{
                .canonical_path = canonical,
                .package = try cloneManifestToLoaded(arena, &man, canonical, 0),
            };
        }
    };
};

fn cloneManifestToLoaded(
    arena: Allocator,
    man: *const zon.Manifest,
    pkg_dir: ?[]const u8,
    size_bytes: u64,
) Allocator.Error!graph_mod.LoadedPackage {
    const deps = try arena.alloc(zon.Dependency, man.dependencies.len);
    for (man.dependencies, 0..) |d, i| {
        deps[i] = .{
            .name = try arena.dupe(u8, d.name),
            .lazy = d.lazy,
            .source = switch (d.source) {
                .remote => |r| .{ .remote = .{
                    .url = try arena.dupe(u8, r.url),
                    .hash = r.hash,
                } },
                .path => |p| .{ .path = try arena.dupe(u8, p) },
            },
        };
    }
    return .{
        .name = try arena.dupe(u8, man.name),
        .version = try arena.dupe(u8, man.version_raw),
        .fingerprint = man.fingerprint,
        .minimum_zig_version = if (man.minimum_zig_version_raw) |v| try arena.dupe(u8, v) else null,
        .pkg_dir = pkg_dir,
        .size_bytes = size_bytes,
        .dependencies = deps,
    };
}

test "store vendors concurrently, detects tampering in verify, preserves live build.zig.zon in standalone, and blocks git injection" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dep_fp: hash_mod.Fingerprint = .{ .id = 0x2468ace0, .checksum = std.hash.Crc32.hash("mini_dep") };
    const dep_zon = try gpa.print(
        \\.{{
        \\    .name = .mini_dep,
        \\    .version = "0.1.0",
        \\    .fingerprint = 0x{x},
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src" }},
        \\}}
        \\
    , .{dep_fp.int()});
    defer gpa.free(dep_zon);

    try tmp.dir.createDirPath(io, "src_dep/mini_dep-0.1.0/src");
    try tmp.dir.writeFile(io, .{ .sub_path = "src_dep/mini_dep-0.1.0/build.zig.zon", .data = dep_zon });
    try tmp.dir.writeFile(io, .{
        .sub_path = "src_dep/mini_dep-0.1.0/build.zig",
        .data =
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    _ = b.addModule("mini_dep", .{ .root_source_file = b.path("src/lib.zig") });
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{ .sub_path = "src_dep/mini_dep-0.1.0/src/lib.zig", .data = "pub const answer: u32 = 42;\n" });

    // Second package to exercise concurrent multi-package vendoring (`pending.items.len > 1`).
    const dep2_fp: hash_mod.Fingerprint = .{ .id = 0x13572468, .checksum = std.hash.Crc32.hash("mini_two") };
    const dep2_zon = try gpa.print(
        \\.{{ .name = .mini_two, .version = "0.1.0", .fingerprint = 0x{x}, .paths = .{{ "build.zig.zon" }} }}
        \\
    , .{dep2_fp.int()});
    defer gpa.free(dep2_zon);
    try tmp.dir.createDirPath(io, "src_dep2/mini_two-0.1.0");
    try tmp.dir.writeFile(io, .{ .sub_path = "src_dep2/mini_two-0.1.0/build.zig.zon", .data = dep2_zon });

    var dep_dir = try tmp.dir.openDir(io, "src_dep/mini_dep-0.1.0", .{ .iterate = true });
    defer dep_dir.close(io);
    const dep_hash = try hash_mod.computePackageHash(gpa, io, dep_dir, "mini_dep", "0.1.0", dep_fp.id, .{ .include_paths = &.{ "build.zig", "build.zig.zon", "src" } });

    var dep2_dir = try tmp.dir.openDir(io, "src_dep2/mini_two-0.1.0", .{ .iterate = true });
    defer dep2_dir.close(io);
    const dep2_hash = try hash_mod.computePackageHash(gpa, io, dep2_dir, "mini_two", "0.1.0", dep2_fp.id, .{ .include_paths = &.{"build.zig.zon"} });

    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const tgz1_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "mini_dep.tar.gz" });
    defer gpa.free(tgz1_abs);
    const tgz2_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "mini_two.tar.gz" });
    defer gpa.free(tgz2_abs);
    const src1_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "src_dep" });
    defer gpa.free(src1_abs);
    const src2_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "src_dep2" });
    defer gpa.free(src2_abs);
    const gcache_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "global-cache" });
    defer gpa.free(gcache_abs);

    const tar1 = std.process.run(gpa, io, .{ .argv = &.{ "env", "COPYFILE_DISABLE=1", "tar", "-czf", tgz1_abs, "-C", src1_abs, "mini_dep-0.1.0" } }) catch return error.SkipZigTest;
    defer gpa.free(tar1.stdout);
    defer gpa.free(tar1.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, tar1.term);

    const tar2 = std.process.run(gpa, io, .{ .argv = &.{ "env", "COPYFILE_DISABLE=1", "tar", "-czf", tgz2_abs, "-C", src2_abs, "mini_two-0.1.0" } }) catch return error.SkipZigTest;
    defer gpa.free(tar2.stdout);
    defer gpa.free(tar2.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, tar2.term);

    const tgz1_bytes = try tmp.dir.readFileAlloc(io, "mini_dep.tar.gz", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(tgz1_bytes);
    const tgz2_bytes = try tmp.dir.readFileAlloc(io, "mini_two.tar.gz", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(tgz2_bytes);

    const app_fp: hash_mod.Fingerprint = .{ .id = 0x13579bdf, .checksum = std.hash.Crc32.hash("consumer") };
    const app_zon = try gpa.print(
        \\.{{
        \\    .name = .consumer,
        \\    .version = "0.1.0",
        \\    .fingerprint = 0x{x},
        \\    .dependencies = .{{
        \\        .mini_dep = .{{
        \\            .url = "https://offline.invalid/mini_dep-0.1.0.tar.gz",
        \\            .hash = "{s}",
        \\        }},
        \\        .mini_two = .{{
        \\            .url = "https://offline.invalid/mini_two-0.1.0.tar.gz",
        \\            .hash = "{s}",
        \\        }},
        \\    }},
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src" }},
        \\}}
        \\
    , .{ app_fp.int(), dep_hash.slice(), dep2_hash.slice() });
    defer gpa.free(app_zon);

    try tmp.dir.createDirPath(io, "app/src");
    try tmp.dir.writeFile(io, .{ .sub_path = "app/build.zig.zon", .data = app_zon });
    try tmp.dir.writeFile(io, .{
        .sub_path = "app/build.zig",
        .data =
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const target = b.standardTargetOptions(.{});
        \\    const dep = b.dependency("mini_dep", .{});
        \\    const exe = b.addExecutable(.{
        \\        .name = "consumer",
        \\        .root_module = b.createModule(.{
        \\            .root_source_file = b.path("src/main.zig"),
        \\            .target = target,
        \\            .imports = &.{.{ .name = "mini_dep", .module = dep.module("mini_dep") }},
        \\        }),
        \\    });
        \\    b.installArtifact(exe);
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{ .sub_path = "app/src/main.zig", .data = "const mini = @import(\"mini_dep\");\npub fn main() void { _ = mini.answer; }\n" });

    var app_dir = try tmp.dir.openDir(io, "app", .{ .iterate = true });
    defer app_dir.close(io);
    var store: Store = .{ .gpa = gpa, .io = io, .project_dir = app_dir, .global_cache_dir = gcache_abs };

    // Reject git argument injection before invoking git.
    try std.testing.expectError(error.InvalidGitUrl, store.materializeGitUrl("git+--upload-pack=sh", null));
    try std.testing.expectError(error.InvalidGitRef, store.materializeGitUrl("git+https://example.com/r.git#--orphan", null));

    try std.testing.expectError(error.IncompleteDependencyGraph, store.prune(true, false));
    const wrong_hash = try hash_mod.PackageHash.parse("mini_dep-0.1.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    try std.testing.expectError(error.HashMismatch, store.materializeArchiveBytes(tgz1_bytes, wrong_hash));

    // Concurrent multi-package vendoring via URL-routed MockTransports (order-independent).
    const kite = @import("kite");
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock1 = kite.testing.MockTransport.init(gpa);
    defer mock1.deinit();
    try mock1.pushResponse(.{ .status = .ok, .body = tgz1_bytes });
    var mock2 = kite.testing.MockTransport.init(gpa);
    defer mock2.deinit();
    try mock2.pushResponse(.{ .status = .ok, .body = tgz2_bytes });

    const RouterTransport = struct {
        m1: *kite.testing.MockTransport,
        m2: *kite.testing.MockTransport,
        fn openExchange(ptr: *anyopaque, req: kite.Transport.ExchangeRequest) anyerror!kite.Transport.Exchange {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (std.mem.find(u8, req.target, "mini_dep") != null) {
                return self.m1.transport().openExchange(req);
            }
            return self.m2.transport().openExchange(req);
        }
        fn transport(self: *@This()) kite.Transport {
            return .{ .ptr = self, .vtable = &.{ .openExchange = openExchange } };
        }
    };
    var router: RouterTransport = .{ .m1 = &mock1, .m2 = &mock2 };

    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, router.transport());
    defer fetcher.deinit();

    const fetched = try store.vendor(&fetcher, false, .{});
    try std.testing.expectEqual(@as(usize, 2), fetched);
    try mock1.expectDrained();
    try mock2.expectDrained();

    // Offline reuse from written-back global cache.
    try tmp.dir.createDirPath(io, "app2");
    try tmp.dir.writeFile(io, .{ .sub_path = "app2/build.zig.zon", .data = app_zon });
    var app2_dir = try tmp.dir.openDir(io, "app2", .{ .iterate = true });
    defer app2_dir.close(io);
    var store2: Store = .{ .gpa = gpa, .io = io, .project_dir = app2_dir, .global_cache_dir = gcache_abs };
    try std.testing.expectEqual(@as(usize, 2), try store2.vendorRoots(&.{"."}, null, .{ .offline = true }));

    // Standalone baking must NOT overwrite live `app/build.zig.zon`.
    const fork_rel = try patch_mod.checkoutFork(gpa, io, app_dir, "zig-pkg", dep_hash.slice(), "mini_dep", "--- a/src/lib.zig\n+++ b/src/lib.zig\n@@ -1,1 +1,1 @@\n-pub const answer: u32 = 42;\n+pub const answer: u32 = 99;\n");
    defer gpa.free(fork_rel);
    _ = try store.vendorStandalone("standalone-pkg", "build.zig.zon");
    const live_zon_after = try app_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(64 * 1024));
    defer gpa.free(live_zon_after);
    try std.testing.expectEqualStrings(app_zon, live_zon_after);
    const standalone_zon = try app_dir.readFileAlloc(io, "standalone-pkg/build.zig.zon.standalone", gpa, .limited(64 * 1024));
    defer gpa.free(standalone_zon);
    try std.testing.expect(!std.mem.eql(u8, app_zon, standalone_zon));

    // `verify` passes on intact trees AND detects real tampering.
    var v_ok = try store.verify();
    defer v_ok.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), v_ok.verified);
    try std.testing.expectEqual(@as(usize, 0), v_ok.failures.len);

    // Verify offline native `zig build --system zig-pkg`.
    const app_abs = try app_dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(app_abs);
    const build_res = std.process.run(gpa, io, .{
        .argv = &.{ "zig", "build", "--system", "zig-pkg" },
        .cwd = .{ .path = app_abs },
    }) catch return error.SkipZigTest;
    defer gpa.free(build_res.stdout);
    defer gpa.free(build_res.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, build_res.term);

    // Tamper with a materialized file and verify `verify()` catches it.
    const tamper_path = try gpa.print("zig-pkg/{s}/src/lib.zig", .{dep_hash.slice()});
    defer gpa.free(tamper_path);
    try app_dir.writeFile(io, .{ .sub_path = tamper_path, .data = "pub const answer: u32 = 666;\n" });
    var v_bad = try store.verify();
    defer v_bad.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), v_bad.verified);
    try std.testing.expectEqual(@as(usize, 1), v_bad.failures.len);
    try std.testing.expectEqualStrings(dep_hash.slice(), v_bad.failures[0].expected_hash);
    try std.testing.expect(v_bad.failures[0].actual_hash != null);
    try std.testing.expect(!std.mem.eql(u8, dep_hash.slice(), v_bad.failures[0].actual_hash.?));

    // Orphan hash dir is pruned while active dependencies are kept.
    const orphan_hash = "orphan-0.0.1-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    try app_dir.createDirPath(io, "zig-pkg/" ++ orphan_hash);
    var report = try store.prune(true, false);
    defer report.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), report.removed.len);
    try std.testing.expectEqualStrings(orphan_hash, report.removed[0]);
    try std.testing.expectEqual(@as(usize, 2), report.kept);
}
