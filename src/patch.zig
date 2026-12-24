//! Pure-Zig Myers multi-hunk unified diff engine and isolated `.zig-cache/rig/forks/` materializer.
//!
//! Original `zig-pkg/<hash>/` directories are never mutated in place: patches and overrides are
//! materialized into `.zig-cache/rig/forks/<pkg>/` for `zig build --fork=<path>`.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const fs_util = @import("fs_util.zig");
const hash_mod = @import("hash.zig");

pub const copyDirRecursive = fs_util.copyDirRecursive;

pub const PatchError = error{
    InvalidPatchHeader,
    HunkMismatch,
    InvalidPackageName,
    BinaryFileNotSupported,
    SymlinkNotAllowed,
    FileAlreadyExists,
    OutOfMemory,
};

const EditKind = enum { equal, delete, insert };
const EditOp = struct {
    kind: EditKind,
    old_idx: usize,
    new_idx: usize,
};

/// Returns lowercase hex SHA-256 of patch bytes for `rig.lock.zon` integrity verification.
pub fn patchSha256Hex(patch_bytes: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(patch_bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

/// Generates a standard multi-hunk unified diff (`git diff` compatible) between two UTF-8 text buffers.
/// Keeps line terminators intact during diffing so CRLF and EOF newline edits round-trip losslessly.
pub fn generateFileDiff(
    gpa: Allocator,
    rel_path: []const u8,
    old_text: []const u8,
    new_text: []const u8,
) Allocator.Error![]u8 {
    if (std.mem.eql(u8, old_text, new_text)) return gpa.alloc(u8, 0);

    // Preserve `\n` on each line so `"b\n"` and `"b"` differ directly in Myers diff.
    const old_lines = try splitLinesWithTerminator(gpa, old_text);
    defer gpa.free(old_lines);
    const new_lines = try splitLinesWithTerminator(gpa, new_text);
    defer gpa.free(new_lines);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    if (old_text.len == 0) {
        try out.print(gpa, "--- /dev/null\n+++ b/{s}\n", .{rel_path});
    } else if (new_text.len == 0) {
        try out.print(gpa, "--- a/{s}\n+++ /dev/null\n", .{rel_path});
    } else {
        try out.print(gpa, "--- a/{s}\n+++ b/{s}\n", .{ rel_path, rel_path });
    }

    const ops = try computeMyersDiff(gpa, old_lines, new_lines);
    defer gpa.free(ops);

    const ctx: usize = 3;
    var i: usize = 0;
    while (i < ops.len) {
        while (i < ops.len and ops[i].kind == .equal) : (i += 1) {}
        if (i >= ops.len) break;

        const hunk_start = i -| ctx;
        var hunk_end = i;
        while (hunk_end < ops.len) {
            if (ops[hunk_end].kind != .equal) {
                hunk_end += 1;
                continue;
            }
            var eq_run: usize = 0;
            while (hunk_end + eq_run < ops.len and ops[hunk_end + eq_run].kind == .equal) : (eq_run += 1) {}
            if (hunk_end + eq_run >= ops.len or eq_run > ctx * 2) {
                hunk_end += @min(eq_run, ctx);
                break;
            }
            hunk_end += eq_run;
        }

        const slice = ops[hunk_start..hunk_end];
        var old_count: usize = 0;
        var new_count: usize = 0;
        for (slice) |op| {
            switch (op.kind) {
                .equal => {
                    old_count += 1;
                    new_count += 1;
                },
                .delete => old_count += 1,
                .insert => new_count += 1,
            }
        }
        const old_start: usize = if (old_count == 0) slice[0].old_idx else slice[0].old_idx + 1;
        const new_start: usize = if (new_count == 0) slice[0].new_idx else slice[0].new_idx + 1;

        try out.print(gpa, "@@ -{d},{d} +{d},{d} @@\n", .{ old_start, old_count, new_start, new_count });
        for (slice) |op| {
            switch (op.kind) {
                .equal => try emitDiffLine(gpa, &out, ' ', old_lines[op.old_idx]),
                .delete => try emitDiffLine(gpa, &out, '-', old_lines[op.old_idx]),
                .insert => try emitDiffLine(gpa, &out, '+', new_lines[op.new_idx]),
            }
        }

        i = hunk_end;
    }

    return out.toOwnedSlice(gpa);
}

fn emitDiffLine(gpa: Allocator, out: *std.ArrayList(u8), prefix: u8, raw_line: []const u8) Allocator.Error!void {
    const has_nl = raw_line.len > 0 and raw_line[raw_line.len - 1] == '\n';
    const body = if (has_nl) raw_line[0 .. raw_line.len - 1] else raw_line;
    try out.append(gpa, prefix);
    try out.appendSlice(gpa, body);
    try out.append(gpa, '\n');
    if (!has_nl) {
        try out.appendSlice(gpa, "\\ No newline at end of file\n");
    }
}

/// Applies a single-file unified diff hunk sequence to `old_text` with bounded offset search
/// and exact trailing-newline preservation.
pub fn applyFileDiff(gpa: Allocator, old_text: []const u8, patch_text: []const u8) PatchError![]u8 {
    const patch_split = try splitLinesExact(gpa, patch_text);
    defer gpa.free(patch_split.lines);
    return applyFileDiffLines(gpa, old_text, patch_split.lines);
}

fn applyFileDiffLines(gpa: Allocator, old_text: []const u8, patch_lines: []const []const u8) PatchError![]u8 {
    const old_split = try splitLinesExact(gpa, old_text);
    defer gpa.free(old_split.lines);
    const old_lines = old_split.lines;

    var out: std.ArrayList([]const u8) = .empty;
    defer out.deinit(gpa);

    var old_idx: usize = 0;
    var i: usize = 0;
    var saw_hunk = false;
    var result_trailing_nl = if (old_text.len > 0) old_split.trailing_nl else true;

    while (i < patch_lines.len) : (i += 1) {
        const line = std.mem.trimEnd(u8, patch_lines[i], "\r");
        if (!std.mem.startsWith(u8, line, "@@ ")) continue;
        saw_hunk = true;

        const hdr = parseHunkHeader(line) orelse return error.InvalidPatchHeader;

        var hunk_body: std.ArrayList([]const u8) = .empty;
        defer hunk_body.deinit(gpa);
        var rem_old = hdr.old_count;
        var rem_new = hdr.new_count;
        var new_ends_without_nl = false;
        var last_op: u8 = 0;

        while (rem_old > 0 or rem_new > 0) {
            i += 1;
            if (i >= patch_lines.len) return error.HunkMismatch;
            const hl = patch_lines[i];
            if (hl.len == 0) return error.InvalidPatchHeader;
            switch (hl[0]) {
                ' ' => {
                    if (rem_old == 0 or rem_new == 0) return error.HunkMismatch;
                    rem_old -= 1;
                    rem_new -= 1;
                    last_op = ' ';
                    try hunk_body.append(gpa, hl);
                },
                '-' => {
                    if (rem_old == 0) return error.HunkMismatch;
                    rem_old -= 1;
                    last_op = '-';
                    try hunk_body.append(gpa, hl);
                },
                '+' => {
                    if (rem_new == 0) return error.HunkMismatch;
                    rem_new -= 1;
                    last_op = '+';
                    try hunk_body.append(gpa, hl);
                },
                '\\' => {
                    if (last_op == '+' or last_op == ' ') new_ends_without_nl = true;
                },
                else => return error.InvalidPatchHeader,
            }
        }
        while (i + 1 < patch_lines.len and patch_lines[i + 1].len > 0 and patch_lines[i + 1][0] == '\\') {
            i += 1;
            if (last_op == '+' or last_op == ' ') new_ends_without_nl = true;
        }

        // Standard unified diff: pure insertion (`old_count == 0`) inserts AFTER `old_start` (0-based index `old_start`).
        const preferred_idx: usize = if (hdr.old_count == 0)
            hdr.old_start
        else if (hdr.old_start > 0)
            hdr.old_start - 1
        else
            0;
        const matched_idx = findHunkMatch(old_lines, old_idx, preferred_idx, hunk_body.items) orelse return error.HunkMismatch;

        while (old_idx < matched_idx) : (old_idx += 1) {
            try out.append(gpa, old_lines[old_idx]);
        }

        for (hunk_body.items) |hl| {
            switch (hl[0]) {
                ' ' => {
                    try out.append(gpa, old_lines[old_idx]);
                    old_idx += 1;
                },
                '-' => old_idx += 1,
                '+' => try out.append(gpa, hl[1..]),
                else => unreachable,
            }
        }

        if (old_idx == old_lines.len) {
            result_trailing_nl = !new_ends_without_nl;
        }
    }
    if (!saw_hunk) return error.InvalidPatchHeader;

    while (old_idx < old_lines.len) : (old_idx += 1) {
        try out.append(gpa, old_lines[old_idx]);
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    for (out.items, 0..) |l, idx| {
        try buf.appendSlice(gpa, l);
        if (idx + 1 < out.items.len or result_trailing_nl) {
            try buf.append(gpa, '\n');
        }
    }
    return buf.toOwnedSlice(gpa);
}

fn findHunkMatch(
    old_lines: []const []const u8,
    min_idx: usize,
    preferred_idx: usize,
    hunk_body: []const []const u8,
) ?usize {
    const start = @max(min_idx, @min(preferred_idx, old_lines.len));
    if (hunkMatchesAt(old_lines, start, hunk_body)) return start;

    // Bounded offset search (±30 lines) tolerates minor upstream line shifts while keeping exact context.
    var delta: usize = 1;
    while (delta <= 30) : (delta += 1) {
        if (start >= min_idx + delta) {
            const candidate = start - delta;
            if (hunkMatchesAt(old_lines, candidate, hunk_body)) return candidate;
        }
        if (start + delta <= old_lines.len) {
            const candidate = start + delta;
            if (hunkMatchesAt(old_lines, candidate, hunk_body)) return candidate;
        }
    }
    return null;
}

fn hunkMatchesAt(old_lines: []const []const u8, start: usize, hunk_body: []const []const u8) bool {
    var pos = start;
    for (hunk_body) |hl| {
        switch (hl[0]) {
            ' ', '-' => {
                if (pos >= old_lines.len or !std.mem.eql(u8, old_lines[pos], hl[1..])) return false;
                pos += 1;
            },
            '+' => {},
            else => return false,
        }
    }
    return true;
}

/// Generates a multi-file unified diff comparing `orig_dir` against `fork_dir` (including added, modified, and deleted files).
pub fn diffDirectories(gpa: Allocator, io: Io, orig_dir: Io.Dir, fork_dir: Io.Dir) ![]u8 {
    var path_set: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer {
        for (path_set.keys()) |k| gpa.free(k);
        path_set.deinit(gpa);
    }

    try collectRelativeFiles(gpa, io, orig_dir, &path_set);
    try collectRelativeFiles(gpa, io, fork_dir, &path_set);

    const rel_paths = try gpa.dupe([]const u8, path_set.keys());
    defer gpa.free(rel_paths);
    std.mem.sortUnstable([]const u8, rel_paths, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);

    var combined: std.ArrayList(u8) = .empty;
    errdefer combined.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();

    for (rel_paths) |rel| {
        const old_bytes = orig_dir.readFileAlloc(io, rel, gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => try gpa.alloc(u8, 0),
            else => return err,
        };
        defer gpa.free(old_bytes);

        const new_bytes = fork_dir.readFileAlloc(io, rel, gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => try gpa.alloc(u8, 0),
            else => return err,
        };
        defer gpa.free(new_bytes);

        if (std.mem.eql(u8, old_bytes, new_bytes)) continue;
        if (std.mem.findScalar(u8, old_bytes, 0) != null or std.mem.findScalar(u8, new_bytes, 0) != null) {
            return error.BinaryFileNotSupported;
        }

        const norm_rel = try hash_mod.normalizePathAlloc(arena_inst.allocator(), rel);
        const diff = try generateFileDiff(gpa, norm_rel, old_bytes, new_bytes);
        defer gpa.free(diff);
        try combined.appendSlice(gpa, diff);
    }
    return combined.toOwnedSlice(gpa);
}

fn collectRelativeFiles(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    set: *std.StringArrayHashMapUnmanaged(void),
) !void {
    var walker = try dir.walk(gpa);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!set.contains(entry.path)) {
            try set.put(gpa, try gpa.dupe(u8, entry.path), {});
        }
    }
}

/// Applies a multi-file unified text diff (create, delete, modify, and content-changing rename)
/// into `target_dir` (always a fork copy, never `zig-pkg/`), rejecting any symlink traversal.
pub fn applyPatchToDir(gpa: Allocator, io: Io, target_dir: Io.Dir, patch_bytes: []const u8) !void {
    const split = try splitLinesExact(gpa, patch_bytes);
    defer gpa.free(split.lines);
    const lines = split.lines;

    var applied_any = false;
    var i: usize = 0;

    while (i < lines.len) {
        if (!std.mem.startsWith(u8, lines[i], "--- ")) {
            i += 1;
            continue;
        }
        // Skip prose/commit-message `---` separators that are not followed by `+++ `.
        if (i + 1 >= lines.len or !std.mem.startsWith(u8, lines[i + 1], "+++ ")) {
            i += 1;
            continue;
        }

        const old_hdr = stripHeaderPath(lines[i]["--- ".len..]);
        const new_hdr = stripHeaderPath(lines[i + 1]["+++ ".len..]);
        const is_create = std.mem.eql(u8, old_hdr, "/dev/null");
        const is_delete = std.mem.eql(u8, new_hdr, "/dev/null");
        if (is_create and is_delete) return error.InvalidPatchHeader;

        const old_rel = if (is_create) stripPrefix(new_hdr, "b/") else stripPrefix(old_hdr, "a/");
        const new_rel = if (is_delete) old_rel else stripPrefix(new_hdr, "b/");
        if (!isSafeRelativePatchPath(old_rel) or !isSafeRelativePatchPath(new_rel)) {
            return error.InvalidPatchHeader;
        }

        const section_start = i + 2;
        i = section_start;
        var has_hunk = false;
        while (i < lines.len and std.mem.startsWith(u8, lines[i], "@@ ")) {
            const hdr = parseHunkHeader(std.mem.trimEnd(u8, lines[i], "\r")) orelse return error.InvalidPatchHeader;
            has_hunk = true;
            i += 1;

            var rem_old = hdr.old_count;
            var rem_new = hdr.new_count;
            while (rem_old > 0 or rem_new > 0) {
                if (i >= lines.len or lines[i].len == 0) return error.HunkMismatch;
                switch (lines[i][0]) {
                    ' ' => {
                        if (rem_old == 0 or rem_new == 0) return error.HunkMismatch;
                        rem_old -= 1;
                        rem_new -= 1;
                    },
                    '-' => {
                        if (rem_old == 0) return error.HunkMismatch;
                        rem_old -= 1;
                    },
                    '+' => {
                        if (rem_new == 0) return error.HunkMismatch;
                        rem_new -= 1;
                    },
                    '\\' => {},
                    else => return error.InvalidPatchHeader,
                }
                i += 1;
            }
            while (i < lines.len and lines[i].len > 0 and lines[i][0] == '\\') : (i += 1) {}
        }
        if (!has_hunk) return error.InvalidPatchHeader;

        // Verify no path component (nor leaf) inside `target_dir` is a symlink before touching disk.
        try fs_util.ensureNoSymlinkComponents(io, target_dir, old_rel, true);
        if (!std.mem.eql(u8, old_rel, new_rel)) {
            try fs_util.ensureNoSymlinkComponents(io, target_dir, new_rel, true);
        }

        const orig = if (is_create) blk: {
            if (target_dir.openFile(io, new_rel, .{})) |existing| {
                existing.close(io);
                return error.FileAlreadyExists;
            } else |err| switch (err) {
                error.FileNotFound => break :blk try gpa.alloc(u8, 0),
                else => return err,
            }
        } else target_dir.readFileAlloc(io, old_rel, gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => try gpa.alloc(u8, 0),
            else => return err,
        };
        defer gpa.free(orig);

        const patched = try applyFileDiffLines(gpa, orig, lines[section_start..i]);
        defer gpa.free(patched);

        if (is_delete) {
            if (patched.len != 0) return error.HunkMismatch;
            target_dir.deleteFile(io, old_rel) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
        } else {
            if (std.fs.path.dirname(new_rel)) |parent| {
                try target_dir.createDirPath(io, parent);
            }
            try target_dir.writeFile(io, .{ .sub_path = new_rel, .data = patched });
            if (!is_create and !std.mem.eql(u8, old_rel, new_rel)) {
                target_dir.deleteFile(io, old_rel) catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => return err,
                };
            }
        }
        applied_any = true;
    }

    if (!applied_any) return error.InvalidPatchHeader;
}

/// Copies an immutable package from `pkg_dir_name/<hash>/` into `.zig-cache/rig/forks/<name>/`
/// and optionally applies a patch. Returns the fork subpath relative to `project_dir`.
pub fn checkoutFork(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    pkg_dir_name: []const u8,
    pkg_hash: []const u8,
    pkg_name: []const u8,
    patch_bytes: ?[]const u8,
) ![]u8 {
    const src_rel = try gpa.print("{s}/{s}", .{ pkg_dir_name, pkg_hash });
    defer gpa.free(src_rel);
    return materializePathFork(gpa, io, project_dir, src_rel, pkg_name, patch_bytes);
}

/// Stages and atomically commits a local directory (plus optional patch) into `.zig-cache/rig/forks/<name>/`.
/// Never leaves a half-patched fork behind if copying or patch application fails.
pub fn materializePathFork(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    src_path: []const u8,
    pkg_name: []const u8,
    patch_bytes: ?[]const u8,
) ![]u8 {
    if (!isSafeForkName(pkg_name)) return error.InvalidPackageName;

    const fork_rel = try gpa.print(".zig-cache/rig/forks/{s}", .{pkg_name});
    errdefer gpa.free(fork_rel);

    const tok = fs_util.nextTempToken(io);
    const stage_rel = try gpa.print(".zig-cache/rig/stage/fork-{x}-{d}", .{ tok.nonce, tok.seq });
    defer gpa.free(stage_rel);

    try project_dir.createDirPath(io, stage_rel);
    errdefer project_dir.deleteTree(io, stage_rel) catch {};

    {
        var src_dir = try project_dir.openDir(io, src_path, .{ .iterate = true });
        defer src_dir.close(io);
        var stage_dir = try project_dir.openDir(io, stage_rel, .{ .iterate = true });
        defer stage_dir.close(io);

        try fs_util.copyDirRecursive(gpa, io, src_dir, stage_dir);
        if (patch_bytes) |pb| {
            try applyPatchToDir(gpa, io, stage_dir, pb);
        }
    }

    try project_dir.createDirPath(io, ".zig-cache/rig/forks");
    project_dir.deleteTree(io, fork_rel) catch {};
    try Io.Dir.rename(project_dir, stage_rel, project_dir, fork_rel, io);
    return fork_rel;
}

/// Removes fork directories under `.zig-cache/rig/forks/` that are no longer in `active_names`.
pub fn pruneStaleForks(
    io: Io,
    project_dir: Io.Dir,
    active_names: *const std.StringHashMapUnmanaged(void),
) !usize {
    var forks_dir = project_dir.openDir(io, ".zig-cache/rig/forks", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return 0,
        else => return err,
    };
    defer forks_dir.close(io);

    var removed: usize = 0;
    var it = forks_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        if (!active_names.contains(entry.name)) {
            if (forks_dir.deleteTree(io, entry.name)) |_| {
                removed += 1;
            } else |_| {}
        }
    }
    return removed;
}

/// Collects all materialized fork directories under `.zig-cache/rig/forks/` for `zig build --fork=...`.
pub fn collectForkPaths(gpa: Allocator, io: Io, project_dir: Io.Dir) ![][]u8 {
    var forks_dir = project_dir.openDir(io, ".zig-cache/rig/forks", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return gpa.alloc([]u8, 0),
        else => return err,
    };
    defer forks_dir.close(io);

    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |p| gpa.free(p);
        out.deinit(gpa);
    }

    var it = forks_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        try out.append(gpa, try gpa.print(".zig-cache/rig/forks/{s}", .{entry.name}));
    }
    std.mem.sortUnstable([]u8, out.items, {}, struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);
    return out.toOwnedSlice(gpa);
}

/// Computes minimal Myers O((N+M)D) edit script (falls back to single replace block if D > 2048).
fn computeMyersDiff(gpa: Allocator, old_lines: []const []const u8, new_lines: []const []const u8) Allocator.Error![]EditOp {
    var prefix: usize = 0;
    while (prefix < old_lines.len and prefix < new_lines.len and
        std.mem.eql(u8, old_lines[prefix], new_lines[prefix])) : (prefix += 1)
    {}

    var old_end = old_lines.len;
    var new_end = new_lines.len;
    while (old_end > prefix and new_end > prefix and
        std.mem.eql(u8, old_lines[old_end - 1], new_lines[new_end - 1]))
    {
        old_end -= 1;
        new_end -= 1;
    }

    const a = old_lines[prefix..old_end];
    const b = new_lines[prefix..new_end];
    const n = a.len;
    const m = b.len;
    const max_d = @min(n + m, 2048);

    var ops: std.ArrayList(EditOp) = .empty;
    errdefer ops.deinit(gpa);

    for (0..prefix) |k| try ops.append(gpa, .{ .kind = .equal, .old_idx = k, .new_idx = k });

    if (n == 0) {
        for (0..m) |j| try ops.append(gpa, .{ .kind = .insert, .old_idx = prefix, .new_idx = prefix + j });
    } else if (m == 0) {
        for (0..n) |j| try ops.append(gpa, .{ .kind = .delete, .old_idx = prefix + j, .new_idx = prefix });
    } else {
        const offset: isize = @intCast(max_d);
        const v_len = 2 * max_d + 1;
        var v = try gpa.alloc(isize, v_len);
        defer gpa.free(v);
        @memset(v, 0);

        var trace: std.ArrayList([]isize) = .empty;
        defer {
            for (trace.items) |row| gpa.free(row);
            trace.deinit(gpa);
        }

        var found_d: ?usize = null;
        var d: usize = 0;
        outer: while (d <= max_d) : (d += 1) {
            try trace.append(gpa, try gpa.dupe(isize, v));
            const di: isize = @intCast(d);
            var k: isize = -di;
            while (k <= di) : (k += 2) {
                const idx: usize = @intCast(k + offset);
                var x: isize = if (k == -di or (k != di and v[idx - 1] < v[idx + 1]))
                    v[idx + 1]
                else
                    v[idx - 1] + 1;
                var y: isize = x - k;
                while (x < @as(isize, @intCast(n)) and y < @as(isize, @intCast(m)) and
                    std.mem.eql(u8, a[@intCast(x)], b[@intCast(y)]))
                {
                    x += 1;
                    y += 1;
                }
                v[idx] = x;
                if (x >= @as(isize, @intCast(n)) and y >= @as(isize, @intCast(m))) {
                    found_d = d;
                    break :outer;
                }
            }
        }

        if (found_d) |fd| {
            var mid_rev: std.ArrayList(EditOp) = .empty;
            defer mid_rev.deinit(gpa);

            var x: isize = @intCast(n);
            var y: isize = @intCast(m);
            var step = fd;
            while (step > 0) : (step -= 1) {
                const prev_v = trace.items[step];
                const k = x - y;
                const si: isize = @intCast(step);
                const idx: usize = @intCast(k + offset);
                const prev_k = if (k == -si or (k != si and prev_v[idx - 1] < prev_v[idx + 1]))
                    k + 1
                else
                    k - 1;
                const prev_x = prev_v[@intCast(prev_k + offset)];
                const prev_y = prev_x - prev_k;

                while (x > prev_x and y > prev_y) {
                    x -= 1;
                    y -= 1;
                    try mid_rev.append(gpa, .{
                        .kind = .equal,
                        .old_idx = prefix + @as(usize, @intCast(x)),
                        .new_idx = prefix + @as(usize, @intCast(y)),
                    });
                }
                if (x == prev_x) {
                    y -= 1;
                    try mid_rev.append(gpa, .{
                        .kind = .insert,
                        .old_idx = prefix + @as(usize, @intCast(x)),
                        .new_idx = prefix + @as(usize, @intCast(y)),
                    });
                } else {
                    x -= 1;
                    try mid_rev.append(gpa, .{
                        .kind = .delete,
                        .old_idx = prefix + @as(usize, @intCast(x)),
                        .new_idx = prefix + @as(usize, @intCast(y)),
                    });
                }
            }
            while (x > 0 and y > 0) {
                x -= 1;
                y -= 1;
                try mid_rev.append(gpa, .{
                    .kind = .equal,
                    .old_idx = prefix + @as(usize, @intCast(x)),
                    .new_idx = prefix + @as(usize, @intCast(y)),
                });
            }
            std.mem.reverse(EditOp, mid_rev.items);
            try ops.appendSlice(gpa, mid_rev.items);
        } else {
            // Bounded fallback when edit distance exceeds 2048 lines.
            for (0..n) |j| try ops.append(gpa, .{ .kind = .delete, .old_idx = prefix + j, .new_idx = prefix });
            for (0..m) |j| try ops.append(gpa, .{ .kind = .insert, .old_idx = old_end, .new_idx = prefix + j });
        }
    }

    var oi = old_end;
    var ni = new_end;
    while (oi < old_lines.len and ni < new_lines.len) : ({
        oi += 1;
        ni += 1;
    }) {
        try ops.append(gpa, .{ .kind = .equal, .old_idx = oi, .new_idx = ni });
    }

    return ops.toOwnedSlice(gpa);
}

/// Validates a single safe directory/package name for `.zig-cache/rig/forks/<name>` and `patches/<name>.patch`.
pub fn isSafeForkName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |c| {
        if (c == '/' or c == '\\' or c == 0) return false;
    }
    return true;
}

fn isSafeRelativePatchPath(rel_path: []const u8) bool {
    if (rel_path.len == 0) return false;
    if (std.mem.indexOfScalar(u8, rel_path, 0) != null) return false;
    if (std.fs.path.isAbsolute(rel_path) or rel_path[0] == '/' or rel_path[0] == '\\') return false;
    if (rel_path.len >= 2 and rel_path[1] == ':') return false; // Reject Windows drive-prefixed paths.
    var it = std.mem.splitAny(u8, rel_path, "/\\");
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

fn stripHeaderPath(raw: []const u8) []const u8 {
    // Strip optional git/diff timestamp after tab and any trailing CR from CRLF patch files.
    return std.mem.trimEnd(u8, std.mem.sliceTo(raw, '\t'), "\r");
}

fn stripPrefix(s: []const u8, prefix: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, s, prefix)) s[prefix.len..] else s;
}

const HunkHeader = struct {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
};

fn parseHunkHeader(header: []const u8) ?HunkHeader {
    const minus_idx = std.mem.indexOfScalar(u8, header, '-') orelse return null;
    const plus_idx = std.mem.indexOfScalarPos(u8, header, minus_idx, '+') orelse return null;
    const old_spec = std.mem.trimEnd(u8, header[minus_idx + 1 .. plus_idx], " ");
    const after_plus = header[plus_idx + 1 ..];
    const end_new = std.mem.indexOfScalar(u8, after_plus, ' ') orelse return null;
    const new_spec = after_plus[0..end_new];

    const old_pair = parseRangeSpec(old_spec) orelse return null;
    const new_pair = parseRangeSpec(new_spec) orelse return null;
    return .{
        .old_start = old_pair[0],
        .old_count = old_pair[1],
        .new_start = new_pair[0],
        .new_count = new_pair[1],
    };
}

fn parseRangeSpec(spec: []const u8) ?struct { usize, usize } {
    if (std.mem.indexOfScalar(u8, spec, ',')) |comma| {
        const start = std.fmt.parseInt(usize, spec[0..comma], 10) catch return null;
        const count = std.fmt.parseInt(usize, spec[comma + 1 ..], 10) catch return null;
        return .{ start, count };
    }
    const start = std.fmt.parseInt(usize, spec, 10) catch return null;
    return .{ start, 1 };
}

fn splitLinesWithTerminator(gpa: Allocator, text: []const u8) Allocator.Error![][]const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer lines.deinit(gpa);
    var pos: usize = 0;
    while (pos < text.len) {
        if (std.mem.indexOfScalarPos(u8, text, pos, '\n')) |nl| {
            try lines.append(gpa, text[pos .. nl + 1]);
            pos = nl + 1;
        } else {
            try lines.append(gpa, text[pos..]);
            break;
        }
    }
    return lines.toOwnedSlice(gpa);
}

const SplitLines = struct {
    lines: [][]const u8,
    trailing_nl: bool,
};

fn splitLinesExact(gpa: Allocator, text: []const u8) Allocator.Error!SplitLines {
    var lines: std.ArrayList([]const u8) = .empty;
    if (text.len == 0) return .{ .lines = try lines.toOwnedSlice(gpa), .trailing_nl = false };

    const trailing_nl = text[text.len - 1] == '\n';
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        try lines.append(gpa, raw);
    }
    if (trailing_nl and lines.items.len > 0 and lines.last().?.len == 0) {
        _ = lines.pop();
    }
    return .{ .lines = try lines.toOwnedSlice(gpa), .trailing_nl = trailing_nl };
}

test "Myers diff emits separate hunks, preserves CRLF and mixed EOF newline edits, and applies -U0 pure inserts" {
    const gpa = std.testing.allocator;

    var old_buf: std.ArrayList(u8) = .empty;
    defer old_buf.deinit(gpa);
    var new_buf: std.ArrayList(u8) = .empty;
    defer new_buf.deinit(gpa);

    for (1..41) |line_no| {
        if (line_no == 2) {
            try old_buf.appendSlice(gpa, "const top = 1;\r\n");
            try new_buf.appendSlice(gpa, "const top = 99;\r\n");
        } else if (line_no == 39) {
            try old_buf.appendSlice(gpa, "const bottom = 1;\n");
            try new_buf.appendSlice(gpa, "const bottom = 2;\n");
        } else {
            try old_buf.print(gpa, "const line_{d} = {d};\n", .{ line_no, line_no });
            try new_buf.print(gpa, "const line_{d} = {d};\n", .{ line_no, line_no });
        }
    }
    try old_buf.appendSlice(gpa, "const eof = true;");
    try new_buf.appendSlice(gpa, "const eof = true;");

    const diff = try generateFileDiff(gpa, "src/big.zig", old_buf.items, new_buf.items);
    defer gpa.free(diff);

    var hunk_count: usize = 0;
    var pos: usize = 0;
    while (std.mem.findPos(u8, diff, pos, "@@ ")) |hit| {
        hunk_count += 1;
        pos = hit + 3;
    }
    try std.testing.expectEqual(@as(usize, 2), hunk_count);

    const applied = try applyFileDiff(gpa, old_buf.items, diff);
    defer gpa.free(applied);
    try std.testing.expectEqualStrings(new_buf.items, applied);

    // Mixed edit + EOF trailing newline removal must round-trip identically.
    const eof_diff = try generateFileDiff(gpa, "f.txt", "a\nb\n", "a\nX\nb");
    defer gpa.free(eof_diff);
    const eof_applied = try applyFileDiff(gpa, "a\nb\n", eof_diff);
    defer gpa.free(eof_applied);
    try std.testing.expectEqualStrings("a\nX\nb", eof_applied);

    // `git diff -U0` pure insertion after line 2 (`@@ -2,0 +3,1 @@`).
    const u0_applied = try applyFileDiff(gpa, "l1\nl2\nl3\n", "@@ -2,0 +3,1 @@\n+inserted\n");
    defer gpa.free(u0_applied);
    try std.testing.expectEqualStrings("l1\nl2\ninserted\nl3\n", u0_applied);

    // Offset tolerance: shifting old file down by 2 lines still applies cleanly.
    const shifted = try std.mem.concat(gpa, u8, &.{ "// header1\n// header2\n", old_buf.items });
    defer gpa.free(shifted);
    const shifted_expected = try std.mem.concat(gpa, u8, &.{ "// header1\n// header2\n", new_buf.items });
    defer gpa.free(shifted_expected);
    const applied_shifted = try applyFileDiff(gpa, shifted, diff);
    defer gpa.free(applied_shifted);
    try std.testing.expectEqualStrings(shifted_expected, applied_shifted);
}

test "applyPatchToDir handles create/delete/rename and blocks path traversal and symlink escape" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "orig/src");
    try tmp.dir.createDirPath(io, "fork/src");
    try tmp.dir.createDirPath(io, "target/src");
    try tmp.dir.createDirPath(io, "outside");
    try tmp.dir.writeFile(io, .{ .sub_path = "outside/victim.txt", .data = "safe\n" });

    const a_old = "const x = 1;\n--- a/literal\n";
    const a_new = "const x = 2;\n--- a/literal\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "orig/src/a.zig", .data = a_old });
    try tmp.dir.writeFile(io, .{ .sub_path = "orig/src/removed.zig", .data = "pub const dead = 1;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "fork/src/a.zig", .data = a_new });
    try tmp.dir.writeFile(io, .{ .sub_path = "fork/src/added.zig", .data = "pub const ok = true;\n" });

    try tmp.dir.writeFile(io, .{ .sub_path = "target/src/a.zig", .data = a_old });
    try tmp.dir.writeFile(io, .{ .sub_path = "target/src/removed.zig", .data = "pub const dead = 1;\n" });

    var orig_dir = try tmp.dir.openDir(io, "orig", .{ .iterate = true });
    defer orig_dir.close(io);
    var fork_dir = try tmp.dir.openDir(io, "fork", .{ .iterate = true });
    defer fork_dir.close(io);
    var target_dir = try tmp.dir.openDir(io, "target", .{ .iterate = true });
    defer target_dir.close(io);

    const patch_bytes = try diffDirectories(gpa, io, orig_dir, fork_dir);
    defer gpa.free(patch_bytes);
    try applyPatchToDir(gpa, io, target_dir, patch_bytes);

    const after_a = try target_dir.readFileAlloc(io, "src/a.zig", gpa, .limited(4096));
    defer gpa.free(after_a);
    try std.testing.expectEqualStrings(a_new, after_a);
    try std.testing.expectError(error.FileNotFound, target_dir.openFile(io, "src/removed.zig", .{}));

    // Rename patch moves old_rel -> new_rel cleanly.
    try applyPatchToDir(gpa, io, target_dir, "--- a/src/added.zig\r\n+++ b/src/renamed.zig\r\n@@ -1,1 +1,1 @@\r\n-pub const ok = true;\n+pub const ok = false;\n");
    try std.testing.expectError(error.FileNotFound, target_dir.openFile(io, "src/added.zig", .{}));
    const renamed = try target_dir.readFileAlloc(io, "src/renamed.zig", gpa, .limited(4096));
    defer gpa.free(renamed);
    try std.testing.expectEqualStrings("pub const ok = false;\n", renamed);

    // Create patch (`--- /dev/null`) must refuse to overwrite or prepend into an existing file.
    try std.testing.expectError(
        error.FileAlreadyExists,
        applyPatchToDir(gpa, io, target_dir, "--- /dev/null\n+++ b/src/renamed.zig\n@@ -0,0 +1,1 @@\n+new\n"),
    );

    // Block absolute path and parent-directory traversal headers.
    try std.testing.expectError(
        error.InvalidPatchHeader,
        applyPatchToDir(gpa, io, target_dir, "--- a//etc/passwd\n+++ b//etc/passwd\n@@ -1,0 +1,1 @@\n+x\n"),
    );
    try std.testing.expectError(
        error.InvalidPatchHeader,
        applyPatchToDir(gpa, io, target_dir, "--- a/../escape.txt\n+++ b/../escape.txt\n@@ -1,0 +1,1 @@\n+x\n"),
    );

    // Block symlink escape inside target_dir on POSIX.
    if (builtin.target.os.tag != .windows) {
        try target_dir.symLink(io, "../outside", "src/escape_link", .{});
        try std.testing.expectError(
            error.SymlinkNotAllowed,
            applyPatchToDir(gpa, io, target_dir, "--- a/src/escape_link/victim.txt\n+++ b/src/escape_link/victim.txt\n@@ -1,1 +1,1 @@\n-safe\n+pwned\n"),
        );
        const still_safe = try tmp.dir.readFileAlloc(io, "outside/victim.txt", gpa, .limited(4096));
        defer gpa.free(still_safe);
        try std.testing.expectEqualStrings("safe\n", still_safe);
    }
}

test "fork lifecycle: checkout, collect, prune stale, and SHA-256" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkg_hash = "demo-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    try tmp.dir.createDirPath(io, "zig-pkg/" ++ pkg_hash ++ "/src");
    try tmp.dir.writeFile(io, .{ .sub_path = "zig-pkg/" ++ pkg_hash ++ "/src/lib.zig", .data = "pub const v = 1;\n" });

    const p = "--- a/src/lib.zig\n+++ b/src/lib.zig\n@@ -1,1 +1,1 @@\n-pub const v = 1;\n+pub const v = 2;\n";
    const sha = patchSha256Hex("abc");
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &sha);

    // Failed patch application must not leave a broken fork directory behind.
    const bad_patch = "--- a/src/lib.zig\n+++ b/src/lib.zig\n@@ -1,1 +1,1 @@\n-pub const v = 999;\n+pub const v = 2;\n";
    try std.testing.expectError(error.HunkMismatch, checkoutFork(gpa, io, tmp.dir, "zig-pkg", pkg_hash, "broken", bad_patch));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, ".zig-cache/rig/forks/broken", .{}));

    const fork1 = try checkoutFork(gpa, io, tmp.dir, "zig-pkg", pkg_hash, "demo", p);
    defer gpa.free(fork1);
    const fork2 = try checkoutFork(gpa, io, tmp.dir, "zig-pkg", pkg_hash, "stale", null);
    defer gpa.free(fork2);

    try std.testing.expectError(error.InvalidPackageName, checkoutFork(gpa, io, tmp.dir, "zig-pkg", pkg_hash, "../evil", null));

    const before = try collectForkPaths(gpa, io, tmp.dir);
    defer {
        for (before) |b| gpa.free(b);
        gpa.free(before);
    }
    try std.testing.expectEqual(@as(usize, 2), before.len);

    var active: std.StringHashMapUnmanaged(void) = .empty;
    defer active.deinit(gpa);
    try active.put(gpa, "demo", {});
    const removed = try pruneStaleForks(io, tmp.dir, &active);
    try std.testing.expectEqual(@as(usize, 1), removed);
}
