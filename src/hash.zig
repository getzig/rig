//! Zig 0.17 package identity (`Fingerprint`, `PackageHash`) and tree hashing.
//!
//! Aligns directory hashing and `PackageHash` encoding with Zig 0.17 `Maker/Package.zig`
//! and `Maker/Fetch.zig`, adding strict name/version character validation so parsed hashes
//! are always safe single path components.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Algo = std.crypto.hash.sha2.Sha256;
pub const Digest = [Algo.digest_length]u8;

/// Package lineage identity matching Zig 0.17 `Package.Fingerprint`.
pub const Fingerprint = packed struct(u64) {
    id: u32,
    checksum: u32,

    pub fn fromInt(raw: u64) Fingerprint {
        return @fromBackingInt(raw);
    }

    pub fn int(self: Fingerprint) u64 {
        return @backingInt(self);
    }

    /// Rejects reserved IDs (`0`, `0xffffffff`) and verifies `crc32(name)`.
    pub fn validate(self: Fingerprint, name: []const u8) bool {
        return switch (self.id) {
            0x00000000, 0xffffffff => false,
            else => std.hash.Crc32.hash(name) == self.checksum,
        };
    }
};

/// Package lineage extracted from a `PackageHash` (`name` + `fingerprint.id`).
pub const ProjectId = struct {
    padded_name: [32]u8,
    fingerprint_id: u32,

    pub fn init(name: []const u8, fingerprint_id: u32) error{InvalidPackageName}!ProjectId {
        if (!isValidPackageName(name)) return error.InvalidPackageName;
        var padded: [32]u8 = @splat(0);
        @memcpy(padded[0..name.len], name);
        return .{ .padded_name = padded, .fingerprint_id = fingerprint_id };
    }

    /// Borrows `self.padded_name`; caller must keep `self` alive while using the slice.
    pub fn nameSlice(self: *const ProjectId) []const u8 {
        return std.mem.sliceTo(&self.padded_name, 0);
    }

    pub fn fingerprint(self: *const ProjectId) Fingerprint {
        return .{
            .id = self.fingerprint_id,
            .checksum = std.hash.Crc32.hash(self.nameSlice()),
        };
    }
};

/// Validated Zig 0.17 package hash (`$name-$semver-$hashplus`).
/// Always construct via `parse` or `init` so `len >= 48`, valid base64url, and path-safe
/// component invariants hold.
pub const PackageHash = struct {
    bytes: [max_len]u8,
    len: u8,

    /// `32 (name) + 1 + 32 (version) + 1 + 44 (base64url of 33-byte hashplus)`.
    pub const max_len = 32 + 1 + 32 + 1 + 44;

    pub const ParseError = error{
        HashTooShort,
        HashTooLong,
        InvalidHashFormat,
        InvalidBase64,
    };

    pub const InitError = error{
        InvalidPackageName,
        InvalidPackageVersion,
    };

    pub fn parse(raw: []const u8) ParseError!PackageHash {
        if (raw.len > max_len) return error.HashTooLong;
        // Minimum valid shape: `a-1-<44 base64url chars>` = 48 bytes.
        if (raw.len < 48) return error.HashTooShort;

        const prefix = raw[0 .. raw.len - 44];
        if (prefix[prefix.len - 1] != '-') return error.InvalidHashFormat;

        const name_and_ver = prefix[0 .. prefix.len - 1];
        const first_dash = std.mem.findScalar(u8, name_and_ver, '-') orelse return error.InvalidHashFormat;
        const pkg_name = name_and_ver[0..first_dash];
        const pkg_ver = name_and_ver[first_dash + 1 ..];
        if (!isValidPackageName(pkg_name)) return error.InvalidHashFormat;
        if (!isValidPackageVersion(pkg_ver)) return error.InvalidHashFormat;

        var decoded: [33]u8 = undefined;
        std.base64.url_safe_no_pad.Decoder.decode(&decoded, raw[raw.len - 44 ..]) catch {
            return error.InvalidBase64;
        };

        var result: PackageHash = .{
            .bytes = @splat(0),
            .len = @intCast(raw.len),
        };
        @memcpy(result.bytes[0..raw.len], raw);
        return result;
    }

    /// Formats `$name-$ver-$base64url(le32(id) || le32(size) || sha256[0..25])`.
    /// Validates untrusted name/version bounds and safe path characters.
    pub fn init(digest: Digest, pkg_name: []const u8, ver: []const u8, id: u32, total_size: u64) InitError!PackageHash {
        if (!isValidPackageName(pkg_name)) return error.InvalidPackageName;
        if (!isValidPackageVersion(ver)) return error.InvalidPackageVersion;

        var result: PackageHash = .{
            .bytes = @splat(0),
            .len = 0,
        };
        var pos: usize = 0;
        @memcpy(result.bytes[pos..][0..pkg_name.len], pkg_name);
        pos += pkg_name.len;
        result.bytes[pos] = '-';
        pos += 1;
        @memcpy(result.bytes[pos..][0..ver.len], ver);
        pos += ver.len;
        result.bytes[pos] = '-';
        pos += 1;

        var hashplus: [33]u8 = undefined;
        const sat_size: u32 = @intCast(@min(total_size, std.math.maxInt(u32)));
        std.mem.writeInt(u32, hashplus[0..4], id, .little);
        std.mem.writeInt(u32, hashplus[4..8], sat_size, .little);
        hashplus[8..].* = digest[0..25].*;
        _ = std.base64.url_safe_no_pad.Encoder.encode(result.bytes[pos..][0..44], &hashplus);
        pos += 44;

        result.len = @intCast(pos);
        return result;
    }

    pub fn slice(self: *const PackageHash) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn eql(a: *const PackageHash, b: *const PackageHash) bool {
        return a.len == b.len and std.mem.eql(u8, a.slice(), b.slice());
    }

    pub fn name(self: *const PackageHash) []const u8 {
        return std.mem.sliceTo(self.slice(), '-');
    }

    pub fn version(self: *const PackageHash) []const u8 {
        const s = self.slice();
        const first_dash = std.mem.findScalar(u8, s, '-') orelse unreachable;
        return s[first_dash + 1 .. s.len - 45];
    }

    pub fn projectId(self: *const PackageHash) ProjectId {
        const hashplus = self.decodeHashplus();
        return ProjectId.init(self.name(), std.mem.readInt(u32, hashplus[0..4], .little)) catch unreachable;
    }

    pub fn fingerprint(self: *const PackageHash) Fingerprint {
        const pid = self.projectId();
        return pid.fingerprint();
    }

    pub fn decompressedSize(self: *const PackageHash) u32 {
        const hashplus = self.decodeHashplus();
        return std.mem.readInt(u32, hashplus[4..8], .little);
    }

    fn decodeHashplus(self: *const PackageHash) [33]u8 {
        const s = self.slice();
        var hashplus: [33]u8 = undefined;
        std.base64.url_safe_no_pad.Decoder.decode(&hashplus, s[s.len - 44 ..]) catch unreachable;
        return hashplus;
    }
};

/// Package names in `PackageHash` must be 1..=32 ASCII `[A-Za-z0-9_]` characters
/// (no `-`, `.`, `/`, `\`, or NUL, guaranteeing a single safe path segment).
pub fn isValidPackageName(name: []const u8) bool {
    if (name.len == 0 or name.len > 32) return false;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    }
    return true;
}

/// Package versions in `PackageHash` must be 1..=32 safe ASCII `[A-Za-z0-9.+_-]` characters
/// without leading `.` or `..` sequences (accepts SemVer and naked `"V"`).
pub fn isValidPackageVersion(ver: []const u8) bool {
    if (ver.len == 0 or ver.len > 32) return false;
    if (ver[0] == '.') return false;
    if (std.mem.find(u8, ver, "..") != null) return false;
    for (ver) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '+' and c != '_' and c != '-') {
            return false;
        }
    }
    return true;
}

/// `.paths` inclusion rule matching Zig 0.17 `Fetch.Filter`.
/// Normalizes filter entries (backslashes, duplicate `/`, `/./`, leading `./`, trailing `/`).
pub const PathFilter = struct {
    /// Empty, `""`, or `"."` includes everything.
    include_paths: []const []const u8 = &.{},

    pub fn includePath(self: PathFilter, sub_path: []const u8) bool {
        if (self.include_paths.len == 0) return true;
        var norm_buf: [std.fs.max_path_bytes]u8 = undefined;
        for (self.include_paths) |raw_p| {
            const p = normalizeFilterPath(raw_p, &norm_buf) orelse continue;
            if (p.len == 0 or std.mem.eql(u8, p, ".")) return true;
            if (std.mem.eql(u8, p, sub_path)) return true;
        }
        var dirname = sub_path;
        while (std.fs.path.dirnamePosix(dirname)) |parent| {
            for (self.include_paths) |raw_p| {
                const p = normalizeFilterPath(raw_p, &norm_buf) orelse continue;
                if (std.mem.eql(u8, p, parent)) return true;
            }
            dirname = parent;
        }
        return false;
    }

    /// Returns true if `dir_path` is included itself or is an ancestor of an included path,
    /// allowing tree walks to prune excluded subtrees (e.g. `.git`, `zig-cache`).
    pub fn shouldTraverseDir(self: PathFilter, dir_path: []const u8) bool {
        if (dir_path.len == 0) return true;
        if (self.includePath(dir_path)) return true;
        var norm_buf: [std.fs.max_path_bytes]u8 = undefined;
        for (self.include_paths) |raw_p| {
            const p = normalizeFilterPath(raw_p, &norm_buf) orelse continue;
            if (p.len > dir_path.len and std.mem.startsWith(u8, p, dir_path) and p[dir_path.len] == '/') {
                return true;
            }
        }
        return false;
    }

    /// Collapses separators (`\` -> `/`, `//` -> `/`) and `.` segments into a canonical POSIX relative path.
    /// Returns `null` if the entry escapes root (`..`) or overflows `buf`.
    fn normalizeFilterPath(raw: []const u8, buf: []u8) ?[]const u8 {
        var len: usize = 0;
        var it = std.mem.tokenizeAny(u8, raw, "/\\");
        while (it.next()) |seg| {
            if (std.mem.eql(u8, seg, ".")) continue;
            if (std.mem.eql(u8, seg, "..")) {
                if (len == 0) return null;
                if (std.mem.findScalarLast(u8, buf[0..len], '/')) |slash| {
                    len = slash;
                } else {
                    len = 0;
                }
                continue;
            }
            if (len > 0) {
                if (len >= buf.len) return null;
                buf[len] = '/';
                len += 1;
            }
            if (len + seg.len > buf.len) return null;
            @memcpy(buf[len..][0..seg.len], seg);
            len += seg.len;
        }
        return buf[0..len];
    }
};

pub const DirHashResult = struct {
    digest: Digest,
    total_size: u64,
    file_count: usize,
};

const HashedEntry = struct {
    normalized_path: []const u8,
    hash: Digest,
    size: u64,

    fn lessThan(_: void, lhs: HashedEntry, rhs: HashedEntry) bool {
        return std.mem.lessThan(u8, lhs.normalized_path, rhs.normalized_path);
    }
};

/// Computes the Zig 0.17 tree digest and total byte size for `dir` under `filter`.
pub fn computeDirHash(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    filter: PathFilter,
) !DirHashResult {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var entries: std.ArrayList(HashedEntry) = .empty;
    defer entries.deinit(gpa);

    var read_buf: [8192]u8 = undefined;
    try walkHashedDir(gpa, arena, io, dir, "", filter, &entries, &read_buf);

    std.mem.sortUnstable(HashedEntry, entries.items, {}, HashedEntry.lessThan);

    var total_hasher = Algo.init(.{});
    var total_size: u64 = 0;
    for (entries.items) |item| {
        total_hasher.update(&item.hash);
        total_size += item.size;
    }

    return .{
        .digest = total_hasher.finalResult(),
        .total_size = total_size,
        .file_count = entries.items.len,
    };
}

fn walkHashedDir(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    prefix: []const u8,
    filter: PathFilter,
    entries: *std.ArrayList(HashedEntry),
    read_buf: *[8192]u8,
) !void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        const norm_path = if (prefix.len == 0)
            try normalizePathAlloc(arena, entry.name)
        else
            try arena.print("{s}/{s}", .{ prefix, entry.name });

        if (entry.kind == .directory) {
            if (!filter.shouldTraverseDir(norm_path)) continue;
            var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
            defer sub.close(io);
            try walkHashedDir(gpa, arena, io, sub, norm_path, filter, entries, read_buf);
            continue;
        }

        if (!filter.includePath(norm_path)) continue;

        var file_hasher = Algo.init(.{});
        file_hasher.update(norm_path);
        var file_size: u64 = 0;

        switch (entry.kind) {
            .file => {
                // Zig 0.17 hashes two zero bytes instead of an executable bit (ziglang/zig#17463).
                file_hasher.update(&.{ 0, 0 });
                var file = try dir.openFile(io, entry.name, .{});
                defer file.close(io);
                while (true) {
                    const n = try file.readPositional(io, &.{read_buf}, file_size);
                    if (n == 0) break;
                    file_size += n;
                    file_hasher.update(read_buf[0..n]);
                }
            },
            .sym_link => {
                const link_len = try dir.readLink(io, entry.name, read_buf);
                const link_slice = read_buf[0..link_len];
                if (std.fs.path.sep != '/') {
                    std.mem.replaceScalar(u8, link_slice, std.fs.path.sep, '/');
                }
                file_hasher.update(link_slice);
            },
            else => return error.IllegalPackageFileType,
        }

        try entries.append(gpa, .{
            .normalized_path = norm_path,
            .hash = file_hasher.finalResult(),
            .size = file_size,
        });
    }
}

pub fn computePackageHash(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    pkg_name: []const u8,
    pkg_version: []const u8,
    fingerprint_id: u32,
    filter: PathFilter,
) !PackageHash {
    // Validate identity bounds before walking disk I/O.
    if (!isValidPackageName(pkg_name)) return error.InvalidPackageName;
    if (!isValidPackageVersion(pkg_version)) return error.InvalidPackageVersion;
    const res = try computeDirHash(gpa, io, dir, filter);
    return PackageHash.init(res.digest, pkg_name, pkg_version, fingerprint_id, res.total_size);
}

/// Computes the naked package hash (`N-V-...`, `id = 0xffff`) when no `build.zig.zon` exists.
pub fn computeNakedPackageHash(gpa: Allocator, io: Io, dir: Io.Dir) !PackageHash {
    const res = try computeDirHash(gpa, io, dir, .{});
    return PackageHash.init(res.digest, "N", "V", 0xffff, res.total_size);
}

pub fn normalizePathAlloc(arena: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    const copy = try arena.dupe(u8, raw);
    if (std.fs.path.sep != '/') {
        std.mem.replaceScalar(u8, copy, std.fs.path.sep, '/');
    }
    return copy;
}

test "PackageHash matches Zig 0.17 reference vector and saturates >4GiB sizes" {
    const digest: Digest = .{
        0xc7, 0xf5, 0x71, 0xb7, 0xb4, 0xe7, 0x6f, 0x3c, 0xdb, 0x87, 0x7a, 0x7f, 0xdd, 0xf9, 0x77, 0x87,
        0x9d, 0xd3, 0x86, 0xfa, 0x73, 0x57, 0x9a, 0xf7, 0x9d, 0x1e, 0xdb, 0x8f, 0x3a, 0xd9, 0xbd, 0x9f,
    };
    const h = try PackageHash.init(digest, "nasm", "2.16.1-3", 0xcafebabe, 10 * 1024 * 1024);
    try std.testing.expectEqualStrings("nasm-2.16.1-3-vrr-ygAAoADH9XG3tOdvPNuHen_d-XeHndOG-nNXmved", h.slice());
    try std.testing.expectEqualStrings("nasm", h.name());
    try std.testing.expectEqualStrings("2.16.1-3", h.version());
    try std.testing.expectEqual(@as(u32, 0xcafebabe), h.projectId().fingerprint_id);
    try std.testing.expect(h.fingerprint().validate("nasm"));
    try std.testing.expectEqual(@as(u32, 10 * 1024 * 1024), h.decompressedSize());

    const parsed = try PackageHash.parse(h.slice());
    try std.testing.expect(h.eql(&parsed));

    const huge = try PackageHash.init(digest, "big", "1.0.0", 7, @as(u64, std.math.maxInt(u32)) + 123);
    try std.testing.expectEqual(std.math.maxInt(u32), huge.decompressedSize());
}

test "PackageHash rejects path traversal, illegal chars, and malformed bounds" {
    const digest: Digest = @splat(0xab);
    const b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // Path traversal & illegal characters must be rejected in both `parse` and `init`.
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("../evil-1.0.0-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("a-../../evil-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("a/b-1.0.0-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("a-1.0.0\\x-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("a\x00b-1.0.0-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("a-.hidden-" ++ b64));
    try std.testing.expectError(error.InvalidPackageName, PackageHash.init(digest, "../evil", "1.0.0", 1, 0));
    try std.testing.expectError(error.InvalidPackageName, PackageHash.init(digest, "bad-name", "1.0.0", 1, 0));
    try std.testing.expectError(error.InvalidPackageVersion, PackageHash.init(digest, "ok", "../1.0.0", 1, 0));

    // Length & base64 boundaries.
    const a33: [33]u8 = @splat('a');
    const v33: [33]u8 = @splat('1');
    const bad44: [44]u8 = @splat('!');
    try std.testing.expectError(error.InvalidPackageName, PackageHash.init(digest, &a33, "1.0.0", 1, 0));
    try std.testing.expectError(error.InvalidPackageVersion, PackageHash.init(digest, "ok", &v33, 1, 0));
    try std.testing.expectError(error.HashTooShort, PackageHash.parse("short"));
    try std.testing.expectError(error.HashTooShort, PackageHash.parse("--" ++ b64));
    try std.testing.expectError(error.HashTooLong, PackageHash.parse(&a33 ++ "-" ++ &v33 ++ "-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("-1.0.0-" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse("abc--" ++ b64));
    try std.testing.expectError(error.InvalidHashFormat, PackageHash.parse(&a33 ++ "-1-" ++ b64));
    try std.testing.expectError(error.InvalidBase64, PackageHash.parse("a-1.0.0-" ++ &bad44));
}

test "Fingerprint validates crc32 and rejects reserved ids" {
    const fp = Fingerprint.fromInt(0xcfdd413952494701);
    try std.testing.expect(fp.validate("rig"));
    try std.testing.expect(!fp.validate("other"));

    const zero_id: Fingerprint = .{ .id = 0, .checksum = std.hash.Crc32.hash("rig") };
    try std.testing.expect(!zero_id.validate("rig"));

    const max_id: Fingerprint = .{ .id = 0xffffffff, .checksum = std.hash.Crc32.hash("rig") };
    try std.testing.expect(!max_id.validate("rig"));
}

test "PathFilter normalizes paths and prunes excluded directories" {
    const filter: PathFilter = .{ .include_paths = &.{ "./build.zig", "src/./sub/", "extra\\nested//mod.zig" } };
    try std.testing.expect(filter.includePath("build.zig"));
    try std.testing.expect(filter.includePath("src/sub/mod.zig"));
    try std.testing.expect(filter.includePath("extra/nested/mod.zig"));
    try std.testing.expect(!filter.includePath("README.md"));
    try std.testing.expect(!filter.includePath("src_extra/a.zig"));

    try std.testing.expect(filter.shouldTraverseDir(""));
    try std.testing.expect(filter.shouldTraverseDir("src"));
    try std.testing.expect(filter.shouldTraverseDir("src/sub"));
    try std.testing.expect(filter.shouldTraverseDir("extra"));
    try std.testing.expect(filter.shouldTraverseDir("extra/nested"));
    try std.testing.expect(!filter.shouldTraverseDir(".git"));
    try std.testing.expect(!filter.shouldTraverseDir("src_extra"));
}

test "computePackageHash and naked hash match real zig fetch oracle in isolated cache" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "pkg/src/sub");
    try tmp.dir.createDirPath(io, "pkg/excluded_dir");
    try tmp.dir.createDirPath(io, "naked");
    try tmp.dir.createDirPath(io, "zig-global-cache");

    const fp: Fingerprint = .{ .id = 0x12345678, .checksum = std.hash.Crc32.hash("oracle_pkg") };
    const manifest_src = try gpa.print(
        \\.{{
        \\    .name = .oracle_pkg,
        \\    .version = "0.2.1",
        \\    .fingerprint = 0x{x},
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src", "link.txt" }},
        \\}}
        \\
    , .{fp.int()});
    defer gpa.free(manifest_src);

    // Include a >8 KiB file to verify multi-chunk positional reads.
    const big_payload = try gpa.alloc(u8, 12000);
    defer gpa.free(big_payload);
    @memset(big_payload, 'Z');

    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/build.zig.zon", .data = manifest_src });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/build.zig", .data = "pub fn build(_: *@import(\"std\").Build) void {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/src/root.zig", .data = "pub const x = 42;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/src/sub/big.txt", .data = big_payload });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/excluded_dir/ignored.txt", .data = "must not affect hash\n" });
    try tmp.dir.symLink(io, "src/root.zig", "pkg/link.txt", .{});
    try tmp.dir.writeFile(io, .{ .sub_path = "naked/hello.txt", .data = "naked payload\n" });

    var pkg_dir = try tmp.dir.openDir(io, "pkg", .{ .iterate = true });
    defer pkg_dir.close(io);
    const computed = try computePackageHash(
        gpa,
        io,
        pkg_dir,
        "oracle_pkg",
        "0.2.1",
        fp.id,
        .{ .include_paths = &.{ "build.zig", "build.zig.zon", "src", "link.txt" } },
    );

    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const pkg_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "pkg" });
    defer gpa.free(pkg_abs);
    const naked_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "naked" });
    defer gpa.free(naked_abs);
    const cache_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "zig-global-cache" });
    defer gpa.free(cache_abs);

    // Isolate global cache via `ZIG_GLOBAL_CACHE_DIR` so tests never pollute host `~/.cache/zig/p/`.
    const env_kv = try gpa.print("ZIG_GLOBAL_CACHE_DIR={s}", .{cache_abs});
    defer gpa.free(env_kv);
    const res = std.process.run(gpa, io, .{
        .argv = &.{ "env", env_kv, "zig", "fetch", pkg_abs },
    }) catch return error.SkipZigTest;
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
    try std.testing.expectEqualStrings(std.mem.trim(u8, res.stdout, " \t\r\n"), computed.slice());

    var naked_dir = try tmp.dir.openDir(io, "naked", .{ .iterate = true });
    defer naked_dir.close(io);
    const computed_naked = try computeNakedPackageHash(gpa, io, naked_dir);
    const naked_res = std.process.run(gpa, io, .{
        .argv = &.{ "env", env_kv, "zig", "fetch", naked_abs },
    }) catch return error.SkipZigTest;
    defer gpa.free(naked_res.stdout);
    defer gpa.free(naked_res.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, naked_res.term);
    try std.testing.expectEqualStrings(std.mem.trim(u8, naked_res.stdout, " \t\r\n"), computed_naked.slice());
}
