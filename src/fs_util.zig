//! Shared filesystem and path-safety primitives (`atomicWriteFile`, symlink checks, recursive copy).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

var temp_seq: std.atomic.Value(u64) = .init(0);

pub const TempToken = struct {
    nonce: u32,
    seq: u64,
};

/// Generates a process- and cross-process-unique token (`32-bit random nonce + monotonic counter`)
/// to prevent temporary file/directory collisions when multiple `rig` processes run concurrently.
pub fn nextTempToken(io: Io) TempToken {
    var rand_bytes: [4]u8 = undefined;
    io.random(&rand_bytes);
    return .{
        .nonce = std.mem.readInt(u32, &rand_bytes, .little),
        .seq = temp_seq.fetchAdd(1, .monotonic),
    };
}

/// Atomically writes `data` to `dir/sub_path` via a unique sibling temp file and rename.
/// Creates missing parent directories automatically; does not preserve existing file permissions or fsync.
pub fn atomicWriteFile(gpa: Allocator, io: Io, dir: Io.Dir, sub_path: []const u8, data: []const u8) !void {
    const parent = std.fs.path.dirname(sub_path);
    const base = std.fs.path.basename(sub_path);
    const tok = nextTempToken(io);

    const tmp_path = if (parent) |p|
        try gpa.print("{s}/.{s}.rig-tmp-{x}-{d}", .{ p, base, tok.nonce, tok.seq })
    else
        try gpa.print(".{s}.rig-tmp-{x}-{d}", .{ base, tok.nonce, tok.seq });
    defer gpa.free(tmp_path);

    if (parent) |p| try dir.createDirPath(io, p);
    errdefer dir.deleteFile(io, tmp_path) catch {};
    try dir.writeFile(io, .{ .sub_path = tmp_path, .data = data });
    try Io.Dir.rename(dir, tmp_path, dir, sub_path, io);
}

/// Rejects any symlink along the path prefixes of `rel_path` (and optionally the leaf itself)
/// under `root_dir`, handling both `/` and `\` separators for cross-platform safety.
pub fn ensureNoSymlinkComponents(
    io: Io,
    root_dir: Io.Dir,
    rel_path: []const u8,
    check_leaf: bool,
) error{SymlinkNotAllowed}!void {
    var link_buf: [256]u8 = undefined;
    var i: usize = 0;
    while (i < rel_path.len) : (i += 1) {
        if (rel_path[i] == '/' or rel_path[i] == '\\') {
            if (i > 0) {
                if (root_dir.readLink(io, rel_path[0..i], &link_buf)) |_| {
                    return error.SymlinkNotAllowed;
                } else |_| {}
            }
        }
    }
    if (check_leaf and rel_path.len > 0) {
        if (root_dir.readLink(io, rel_path, &link_buf)) |_| {
            return error.SymlinkNotAllowed;
        } else |_| {}
    }
}

/// Recursively copies files and symlinks from `src_dir` to `dst_dir` (creating subdirectories as needed).
pub fn copyDirRecursive(gpa: Allocator, io: Io, src_dir: Io.Dir, dst_dir: Io.Dir) !void {
    var it = src_dir.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                try dst_dir.createDirPath(io, entry.name);
                var sub_src = try src_dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub_src.close(io);
                var sub_dst = try dst_dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub_dst.close(io);
                try copyDirRecursive(gpa, io, sub_src, sub_dst);
            },
            .file => {
                try Io.Dir.copyFile(src_dir, entry.name, dst_dir, entry.name, io, .{});
            },
            .sym_link => {
                var target_buf: [std.fs.max_path_bytes]u8 = undefined;
                const n = try src_dir.readLink(io, entry.name, &target_buf);
                try dst_dir.symLink(io, target_buf[0..n], entry.name, .{});
            },
            else => {},
        }
    }
}

test "atomicWriteFile creates parents, replaces target, and leaves no temp files" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try atomicWriteFile(gpa, io, tmp.dir, "nested/config.zon", "v1");
    try atomicWriteFile(gpa, io, tmp.dir, "nested/config.zon", "v2");

    const got = try tmp.dir.readFileAlloc(io, "nested/config.zon", gpa, .limited(1024));
    defer gpa.free(got);
    try std.testing.expectEqualStrings("v2", got);

    var nested = try tmp.dir.openDir(io, "nested", .{ .iterate = true });
    defer nested.close(io);
    var count: usize = 0;
    var it = nested.iterate();
    while (try it.next(io)) |entry| {
        count += 1;
        try std.testing.expectEqualStrings("config.zon", entry.name);
    }
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "ensureNoSymlinkComponents blocks symlinks on both slash and backslash prefixes" {
    if (@import("builtin").target.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "real");
    try tmp.dir.symLink(io, "real", "link_dir", .{});

    try ensureNoSymlinkComponents(io, tmp.dir, "real/file.zig", true);
    try std.testing.expectError(error.SymlinkNotAllowed, ensureNoSymlinkComponents(io, tmp.dir, "link_dir/file.zig", false));
    try std.testing.expectError(error.SymlinkNotAllowed, ensureNoSymlinkComponents(io, tmp.dir, "link_dir\\file.zig", false));
    try std.testing.expectError(error.SymlinkNotAllowed, ensureNoSymlinkComponents(io, tmp.dir, "link_dir", true));
}
