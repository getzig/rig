//! Safe streaming archive extraction, post-strip symlink auditing, and Zig 0.17 package verification.
//!
//! Security invariants:
//! 1. Rejects unsafe/escaping archive paths, writes through existing symlink directories, and
//!    any symlink escaping the final unpacked package root (even after stripping outer wrapper dirs).
//! 2. Enforces `max_unpacked_package_bytes` and `max_archive_entries` before committing files.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const fs_util = @import("fs_util.zig");
const hash_mod = @import("hash.zig");
const zon = @import("zon.zig");

/// Maximum total unpacked package size accepted from a single archive (1 GiB).
pub const max_unpacked_package_bytes: u64 = 1024 * 1024 * 1024;
/// Maximum number of entries in a single archive (guards against tiny-file inode bombs).
pub const max_archive_entries: usize = 100_000;

pub const ArchiveFormat = enum {
    tar_gz,
    tar_xz,
    tar_zst,
    zip,
    tar,
};

/// Streams and verifies an archive file on disk against `expected` without buffering it in RAM.
pub fn verifyArchiveFile(
    gpa: Allocator,
    io: Io,
    work_dir: Io.Dir,
    archive_rel: []const u8,
    expected: hash_mod.PackageHash,
) !void {
    try work_dir.createDirPath(io, ".verify-tmp");
    const tok = fs_util.nextTempToken(io);
    const stage_rel = try gpa.print(".verify-tmp/s-{x}-{d}", .{ tok.nonce, tok.seq });
    defer gpa.free(stage_rel);

    try work_dir.createDirPath(io, stage_rel);
    defer {
        work_dir.deleteTree(io, stage_rel) catch {};
        work_dir.deleteDir(io, ".verify-tmp") catch {};
    }

    {
        var stage_dir = try work_dir.openDir(io, stage_rel, .{ .iterate = true });
        defer stage_dir.close(io);
        _ = try extractArchiveFile(gpa, io, work_dir, archive_rel, archive_rel, stage_dir);
    }

    const pkg_root_rel = try findUnpackedPackageRoot(gpa, io, work_dir, stage_rel);
    defer gpa.free(pkg_root_rel);

    var pkg_dir = try work_dir.openDir(io, pkg_root_rel, .{ .iterate = true });
    defer pkg_dir.close(io);

    try verifyTreeSymlinksWithinRoot(gpa, io, pkg_dir);
    const computed = try computeAndPruneExcluded(gpa, io, pkg_dir);
    if (!computed.eql(&expected)) return error.HashMismatch;
}

/// Detects archive format by magic bytes (with URL extension fallback) and extracts safely into `dest_dir`.
pub fn extractArchiveFile(
    gpa: Allocator,
    io: Io,
    archive_dir: Io.Dir,
    archive_rel: []const u8,
    url_hint: []const u8,
    dest_dir: Io.Dir,
) !ArchiveFormat {
    return extractArchiveFileWithLimit(gpa, io, archive_dir, archive_rel, url_hint, dest_dir, max_unpacked_package_bytes);
}

pub fn extractArchiveFileWithLimit(
    gpa: Allocator,
    io: Io,
    archive_dir: Io.Dir,
    archive_rel: []const u8,
    url_hint: []const u8,
    dest_dir: Io.Dir,
    max_unpacked_bytes: u64,
) !ArchiveFormat {
    var file = try archive_dir.openFile(io, archive_rel, .{});
    defer file.close(io);

    var magic: [6]u8 = @splat(0);
    const magic_len = try file.readPositional(io, &.{&magic}, 0);
    const fmt = detectArchiveFormat(magic[0..magic_len], url_hint);

    const rbuf = try gpa.alloc(u8, 32 * 1024);
    defer gpa.free(rbuf);
    var fr: Io.File.Reader = .init(file, io, rbuf);

    switch (fmt) {
        .tar_gz => {
            const window_buf = try gpa.alloc(u8, std.compress.flate.max_window_len);
            defer gpa.free(window_buf);
            var decomp: std.compress.flate.Decompress = .init(&fr.interface, .gzip, window_buf);
            try extractTarSafe(gpa, io, dest_dir, &decomp.reader, max_unpacked_bytes);
        },
        .tar_xz => {
            const xz_buf = try gpa.alloc(u8, 64 * 1024);
            var xz_owned = true;
            errdefer if (xz_owned) gpa.free(xz_buf);
            var decomp = try std.compress.xz.Decompress.init(&fr.interface, gpa, xz_buf);
            xz_owned = false; // `decomp.deinit()` owns and frees `xz_buf` once `init` succeeds.
            defer decomp.deinit();
            try extractTarSafe(gpa, io, dest_dir, &decomp.reader, max_unpacked_bytes);
        },
        .tar_zst => {
            const zstd_buf = try gpa.alloc(u8, std.compress.zstd.default_window_len + std.compress.zstd.block_size_max);
            defer gpa.free(zstd_buf);
            var decomp: std.compress.zstd.Decompress = .init(&fr.interface, zstd_buf, .{});
            try extractTarSafe(gpa, io, dest_dir, &decomp.reader, max_unpacked_bytes);
        },
        .zip => {
            try preflightValidateZip(gpa, &fr, max_unpacked_bytes);
            try fr.seekTo(0);
            try std.zip.extract(dest_dir, &fr, .{});
        },
        .tar => {
            try extractTarSafe(gpa, io, dest_dir, &fr.interface, max_unpacked_bytes);
        },
    }
    return fmt;
}

/// Safe streaming tar extractor: rejects unsafe paths, writes through symlink dirs, escaping symlinks,
/// and enforces `max_unpacked_bytes` and `max_archive_entries` before writing.
fn extractTarSafe(
    gpa: Allocator,
    io: Io,
    dest_dir: Io.Dir,
    reader: *Io.Reader,
    max_unpacked_bytes: u64,
) !void {
    const file_name_buf = try gpa.alloc(u8, Io.Dir.max_path_bytes);
    defer gpa.free(file_name_buf);
    const link_name_buf = try gpa.alloc(u8, Io.Dir.max_path_bytes);
    defer gpa.free(link_name_buf);
    const write_buf = try gpa.alloc(u8, 16 * 1024);
    defer gpa.free(write_buf);

    var it: std.tar.Iterator = .init(reader, .{
        .file_name_buffer = file_name_buf,
        .link_name_buffer = link_name_buf,
    });

    var total_bytes: u64 = 0;
    var entry_count: usize = 0;

    while (try it.next()) |file| {
        entry_count += 1;
        if (entry_count > max_archive_entries) return error.PackageTooLarge;

        const clean_name = sanitizeArchiveEntryPath(file.name) orelse return error.UnsafeArchivePath;
        if (clean_name.len == 0) {
            if (file.kind == .directory) continue;
            return error.UnsafeArchivePath;
        }

        fs_util.ensureNoSymlinkComponents(io, dest_dir, clean_name, false) catch {
            return error.UnsafeArchiveSymlink;
        };

        switch (file.kind) {
            .directory => {
                try dest_dir.createDirPath(io, clean_name);
            },
            .file => {
                total_bytes = std.math.add(u64, total_bytes, file.size) catch return error.PackageTooLarge;
                if (total_bytes > max_unpacked_bytes) return error.PackageTooLarge;

                if (std.fs.path.dirname(clean_name)) |parent| {
                    try dest_dir.createDirPath(io, parent);
                }
                const perms: Io.File.Permissions = if (builtin.target.os.tag == .windows)
                    .default_file
                else
                    .fromMode(if (file.mode & 0o111 != 0) 0o755 else 0o644);
                var fs_file = try dest_dir.createFile(io, clean_name, .{ .exclusive = true, .permissions = perms });
                defer fs_file.close(io);
                var fw = fs_file.writer(io, write_buf);
                try it.streamRemaining(file, &fw.interface);
                try fw.interface.flush();
            },
            .sym_link => {
                if (!isSafeArchiveSymlinkTarget(clean_name, file.link_name)) {
                    return error.UnsafeArchiveSymlink;
                }
                if (std.fs.path.dirname(clean_name)) |parent| {
                    try dest_dir.createDirPath(io, parent);
                }
                try dest_dir.symLink(io, file.link_name, clean_name, .{});
            },
        }
    }
}

/// Validates ZIP central directory headers (note: trusts header `uncompressed_size` before `std.zip.extract`).
fn preflightValidateZip(gpa: Allocator, fr: *Io.File.Reader, max_unpacked_bytes: u64) !void {
    var iter = try std.zip.Iterator.init(fr);
    const name_buf = try gpa.alloc(u8, Io.Dir.max_path_bytes);
    defer gpa.free(name_buf);

    var total_bytes: u64 = 0;
    var entry_count: usize = 0;
    while (try iter.next()) |entry| {
        entry_count += 1;
        if (entry_count > max_archive_entries) return error.PackageTooLarge;
        total_bytes = std.math.add(u64, total_bytes, entry.uncompressed_size) catch return error.PackageTooLarge;
        if (total_bytes > max_unpacked_bytes) return error.PackageTooLarge;
        const fname = try entry.getFilename(fr, name_buf, .{});
        if (sanitizeArchiveEntryPath(fname) == null) return error.UnsafeArchivePath;
    }
}

/// Normalizes a relative archive path (`./a/b/` -> `a/b`), returning null on absolute, NUL, drive, or `..` escapes.
pub fn sanitizeArchiveEntryPath(raw: []const u8) ?[]const u8 {
    if (std.mem.findScalar(u8, raw, 0) != null) return null;
    if (raw.len >= 2 and raw[1] == ':') return null;
    if (raw.len > 0 and (raw[0] == '/' or raw[0] == '\\')) return null;

    var s = raw;
    while (std.mem.startsWith(u8, s, "./")) s = s[2..];
    while (s.len > 0 and s[s.len - 1] == '/') s = s[0 .. s.len - 1];
    if (s.len == 0 or std.mem.eql(u8, s, ".")) return "";

    var it = std.mem.splitAny(u8, s, "/\\");
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return null;
    }
    return s;
}

/// Verifies a symlink at `entry_path` pointing to `link_target` is relative and never climbs above root.
pub fn isSafeArchiveSymlinkTarget(entry_path: []const u8, link_target: []const u8) bool {
    if (link_target.len == 0) return false;
    if (std.mem.findScalar(u8, link_target, 0) != null) return false;
    if (link_target[0] == '/' or link_target[0] == '\\') return false;
    if (link_target.len >= 2 and link_target[1] == ':') return false;

    var depth: isize = 0;
    if (std.fs.path.dirnamePosix(entry_path)) |parent| {
        var pit = std.mem.tokenizeScalar(u8, parent, '/');
        while (pit.next() != null) depth += 1;
    }

    var it = std.mem.splitAny(u8, link_target, "/\\");
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            depth -= 1;
            if (depth < 0) return false;
        } else {
            depth += 1;
        }
    }
    return true;
}

/// Audits all symlinks inside the final unpacked `pkg_dir` after outer wrapper directories are stripped,
/// blocking escapes like `pkg-1.0.0/evil -> ../outside` that looked safe before stripping.
pub fn verifyTreeSymlinksWithinRoot(gpa: Allocator, io: Io, pkg_dir: Io.Dir) !void {
    const pkg_real = try pkg_dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(pkg_real);

    var walker = try pkg_dir.walk(gpa);
    defer walker.deinit();

    var link_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .sym_link) continue;
        const norm_entry = try hash_mod.normalizePathAlloc(arena, entry.path);
        const link_len = try pkg_dir.readLink(io, entry.path, &link_buf);
        const target = link_buf[0..link_len];
        if (!isSafeArchiveSymlinkTarget(norm_entry, target)) {
            return error.UnsafeArchiveSymlink;
        }
        // If the symlink target resolves on disk (including chained symlinks), ensure it stays under `pkg_real`.
        if (pkg_dir.realPathFileAlloc(io, entry.path, gpa)) |resolved_real| {
            defer gpa.free(resolved_real);
            const within = std.mem.eql(u8, resolved_real, pkg_real) or
                (std.mem.startsWith(u8, resolved_real, pkg_real) and
                    resolved_real.len > pkg_real.len and
                    (resolved_real[pkg_real.len] == '/' or resolved_real[pkg_real.len] == '\\'));
            if (!within) return error.UnsafeArchiveSymlink;
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {}, // Dangling relative symlink already lexically verified above.
            else => return error.UnsafeArchiveSymlink,
        }
    }
}

pub fn detectArchiveFormat(magic: []const u8, url_hint: []const u8) ArchiveFormat {
    if (magic.len >= 2 and magic[0] == 0x1f and magic[1] == 0x8b) return .tar_gz;
    if (magic.len >= 6 and std.mem.eql(u8, magic[0..6], &.{ 0xfd, '7', 'z', 'X', 'Z', 0x00 })) return .tar_xz;
    if (magic.len >= 4 and std.mem.eql(u8, magic[0..4], &.{ 0x28, 0xb5, 0x2f, 0xfd })) return .tar_zst;
    if (magic.len >= 4 and std.mem.eql(u8, magic[0..4], &.{ 'P', 'K', 0x03, 0x04 })) return .zip;

    const clean = std.mem.sliceTo(url_hint, '?');
    if (std.mem.endsWith(u8, clean, ".tar.xz") or std.mem.endsWith(u8, clean, ".txz")) return .tar_xz;
    if (std.mem.endsWith(u8, clean, ".tar.zst")) return .tar_zst;
    if (std.mem.endsWith(u8, clean, ".zip")) return .zip;
    if (std.mem.endsWith(u8, clean, ".tar")) return .tar;
    return .tar_gz;
}

/// Walks down single-directory archive wrappers (up to 4 levels) until `build.zig.zon` or a multi-entry root is reached.
pub fn findUnpackedPackageRoot(gpa: Allocator, io: Io, root: Io.Dir, start_rel: []const u8) ![]u8 {
    var cur = try gpa.dupe(u8, start_rel);
    errdefer gpa.free(cur);

    var depth: usize = 0;
    while (depth < 4) : (depth += 1) {
        var dir = try root.openDir(io, cur, .{ .iterate = true });
        defer dir.close(io);

        var single_subdir: ?[]u8 = null;
        defer if (single_subdir) |s| gpa.free(s);

        var visible_count: usize = 0;
        var has_manifest = false;
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            if (std.mem.eql(u8, entry.name, "build.zig.zon")) {
                has_manifest = true;
                break;
            }
            if (std.mem.startsWith(u8, entry.name, "._")) continue;
            visible_count += 1;
            if (entry.kind == .directory and visible_count == 1) {
                single_subdir = try gpa.dupe(u8, entry.name);
            }
        }

        if (has_manifest or visible_count != 1 or single_subdir == null) break;

        const next = try std.fs.path.join(gpa, &.{ cur, single_subdir.? });
        gpa.free(cur);
        cur = next;
    }
    return cur;
}

/// Computes the Zig 0.17 `PackageHash` for an already-unpacked directory without mutating it.
pub fn computePackageDirHash(gpa: Allocator, io: Io, pkg_dir: Io.Dir) !hash_mod.PackageHash {
    const man_bytes = pkg_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return hash_mod.computeNakedPackageHash(gpa, io, pkg_dir),
        else => return err,
    };
    defer gpa.free(man_bytes);

    var man = try zon.Manifest.parse(gpa, man_bytes);
    defer man.deinit(gpa);

    const filter: hash_mod.PathFilter = .{ .include_paths = man.paths };
    const fp_id: u32 = if (man.fingerprint) |fp| fp.id else 0;
    return hash_mod.computePackageHash(gpa, io, pkg_dir, man.name, man.version_raw, fp_id, filter);
}

/// Applies `.paths` filtering (deleting excluded files and emptied dirs) and computes the Zig 0.17 `PackageHash`.
pub fn computeAndPruneExcluded(gpa: Allocator, io: Io, pkg_dir: Io.Dir) !hash_mod.PackageHash {
    const man_bytes = pkg_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => {
            const ph = try hash_mod.computeNakedPackageHash(gpa, io, pkg_dir);
            if (ph.decompressedSize() > max_unpacked_package_bytes) return error.PackageTooLarge;
            return ph;
        },
        else => return err,
    };
    defer gpa.free(man_bytes);

    var man = try zon.Manifest.parse(gpa, man_bytes);
    defer man.deinit(gpa);

    const filter: hash_mod.PathFilter = .{ .include_paths = man.paths };

    var excluded_files: std.ArrayList([]u8) = .empty;
    defer {
        for (excluded_files.items) |p| gpa.free(p);
        excluded_files.deinit(gpa);
    }
    var excluded_dirs: std.ArrayList([]u8) = .empty;
    defer {
        for (excluded_dirs.items) |p| gpa.free(p);
        excluded_dirs.deinit(gpa);
    }
    {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        defer arena_inst.deinit();
        var walker = try pkg_dir.walk(gpa);
        defer walker.deinit();
        while (try walker.next(io)) |entry| {
            const norm = try hash_mod.normalizePathAlloc(arena_inst.allocator(), entry.path);
            if (!filter.includePath(norm)) {
                if (entry.kind == .directory) {
                    const dup = try gpa.dupe(u8, entry.path);
                    errdefer gpa.free(dup);
                    try excluded_dirs.append(gpa, dup);
                } else {
                    const dup = try gpa.dupe(u8, entry.path);
                    errdefer gpa.free(dup);
                    try excluded_files.append(gpa, dup);
                }
            }
        }
    }
    for (excluded_files.items) |rel| pkg_dir.deleteFile(io, rel) catch {};
    std.mem.sortUnstable([]u8, excluded_dirs.items, {}, struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return a.len > b.len;
        }
    }.lessThan);
    for (excluded_dirs.items) |rel| pkg_dir.deleteDir(io, rel) catch {};

    const res = try hash_mod.computeDirHash(gpa, io, pkg_dir, filter);
    if (res.total_size > max_unpacked_package_bytes) return error.PackageTooLarge;
    const fp_id: u32 = if (man.fingerprint) |fp| fp.id else 0;
    return hash_mod.PackageHash.init(res.digest, man.name, man.version_raw, fp_id, res.total_size);
}

test "extractTarSafe blocks symlink escape, post-strip wrapper escape, bombs, and xz failure leaks" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "stage");
    try tmp.dir.createDirPath(io, "outside");

    // 1. Direct symlink escape in tar root.
    var tar_buf: std.Io.Writer.Allocating = .init(gpa);
    defer tar_buf.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
    try tw.writeLink("escape", "../outside", .{});
    try tw.writeFileBytes("escape/pwned", "owned", .{});
    try tar_buf.writer.splatByteAll(0, 1024);

    try tmp.dir.writeFile(io, .{ .sub_path = "evil.tar", .data = tar_buf.written() });
    var stage_dir = try tmp.dir.openDir(io, "stage", .{ .iterate = true });
    defer stage_dir.close(io);
    try std.testing.expectError(
        error.UnsafeArchiveSymlink,
        extractArchiveFile(gpa, io, tmp.dir, "evil.tar", "evil.tar", stage_dir),
    );
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "outside/pwned", .{}));

    // 2. Post-strip wrapper symlink escape: `pkg-1.0.0/evil_link -> ../outside` passes pre-strip depth=1
    //    but MUST be rejected once `findUnpackedPackageRoot` strips `pkg-1.0.0/`.
    if (builtin.target.os.tag != .windows) {
        var wrap_buf: std.Io.Writer.Allocating = .init(gpa);
        defer wrap_buf.deinit();
        var ww: std.tar.Writer = .{ .underlying_writer = &wrap_buf.writer };
        try ww.writeFileBytes("pkg-1.0.0/build.zig.zon", ".{ .name = .pkg, .version = \"1.0.0\", .paths = .{ \"\" } }\n", .{});
        try ww.writeLink("pkg-1.0.0/evil_link", "../outside", .{});
        try wrap_buf.writer.splatByteAll(0, 1024);

        try tmp.dir.writeFile(io, .{ .sub_path = "wrap_escape.tar", .data = wrap_buf.written() });
        const dummy_hash = try hash_mod.PackageHash.parse("pkg-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        try std.testing.expectError(
            error.UnsafeArchiveSymlink,
            verifyArchiveFile(gpa, io, tmp.dir, "wrap_escape.tar", dummy_hash),
        );
    }

    // 3. Streaming unpacked byte cap aborts extraction before writing excessive payload.
    var bomb_buf: std.Io.Writer.Allocating = .init(gpa);
    defer bomb_buf.deinit();
    var bw: std.tar.Writer = .{ .underlying_writer = &bomb_buf.writer };
    try bw.writeFileBytes("big.txt", "0123456789ABCDEF", .{});
    try bomb_buf.writer.splatByteAll(0, 1024);
    try tmp.dir.writeFile(io, .{ .sub_path = "bomb.tar", .data = bomb_buf.written() });
    try std.testing.expectError(
        error.PackageTooLarge,
        extractArchiveFileWithLimit(gpa, io, tmp.dir, "bomb.tar", "bomb.tar", stage_dir, 8),
    );

    // 4. Corrupt `.tar.xz` stream must clean up `xz_buf` with zero memory leaks.
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.tar.xz", .data = &.{ 0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x00 } });
    try std.testing.expectError(
        error.EndOfStream,
        extractArchiveFile(gpa, io, tmp.dir, "bad.tar.xz", "bad.tar.xz", stage_dir),
    );
}
