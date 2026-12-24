//! Semantic version range constraints (`^`, `~`, `>=`, `<`, `=`, `!=`, `*`, `x`, hyphen, AND/OR).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Version = std.SemanticVersion;

pub const Op = enum {
    any,
    eq,
    neq,
    gt,
    gte,
    lt,
    lte,
    caret,
    tilde,
};

pub const Precision = enum {
    major,
    minor,
    patch,
};

pub const Comparator = struct {
    op: Op,
    version: Version = .{ .major = 0, .minor = 0, .patch = 0 },
    precision: Precision = .patch,

    pub fn matches(self: Comparator, v: Version) bool {
        return switch (self.op) {
            .any => true,
            .eq => switch (self.precision) {
                .patch => compare(v, self.version) == .eq,
                .minor => v.major == self.version.major and v.minor == self.version.minor,
                .major => v.major == self.version.major,
            },
            .neq => !((Comparator{ .op = .eq, .version = self.version, .precision = self.precision }).matches(v)),
            .gt => switch (self.precision) {
                .patch => compare(v, self.version) == .gt,
                .minor => v.major > self.version.major or (v.major == self.version.major and v.minor > self.version.minor),
                .major => v.major > self.version.major,
            },
            .gte => compare(v, self.version) != .lt,
            .lt => compareCoreOrFullLt(v, self.version),
            .lte => switch (self.precision) {
                .patch => compare(v, self.version) != .gt,
                .minor => v.major < self.version.major or (v.major == self.version.major and v.minor <= self.version.minor),
                .major => v.major <= self.version.major,
            },
            .caret => matchesCaret(v, self.version, self.precision),
            .tilde => matchesTilde(v, self.version, self.precision),
        };
    }

    fn compareCoreOrFullLt(v: Version, bound: Version) bool {
        if (bound.pre == null and v.pre != null) {
            return compareCore(v, bound) == .lt;
        }
        return compare(v, bound) == .lt;
    }

    fn matchesCaret(v: Version, base: Version, prec: Precision) bool {
        if (compare(v, base) == .lt) return false;
        const max = std.math.maxInt(usize);
        const upper: Version = switch (prec) {
            .major => if (base.major == max) return true else .{ .major = base.major + 1, .minor = 0, .patch = 0 },
            .minor => if (base.major > 0)
                (if (base.major == max) return true else .{ .major = base.major + 1, .minor = 0, .patch = 0 })
            else if (base.minor == max)
                return true
            else
                .{ .major = 0, .minor = base.minor + 1, .patch = 0 },
            .patch => if (base.major > 0)
                (if (base.major == max) return true else .{ .major = base.major + 1, .minor = 0, .patch = 0 })
            else if (base.minor > 0)
                (if (base.minor == max) return true else .{ .major = 0, .minor = base.minor + 1, .patch = 0 })
            else if (base.patch == max)
                return true
            else
                .{ .major = 0, .minor = 0, .patch = base.patch + 1 },
        };
        return compareCore(v, upper) == .lt;
    }

    fn matchesTilde(v: Version, base: Version, prec: Precision) bool {
        if (compare(v, base) == .lt) return false;
        const max = std.math.maxInt(usize);
        const upper: Version = switch (prec) {
            .major => if (base.major == max) return true else .{ .major = base.major + 1, .minor = 0, .patch = 0 },
            .minor, .patch => if (base.minor == max)
                (if (base.major == max) return true else .{ .major = base.major + 1, .minor = 0, .patch = 0 })
            else
                .{ .major = base.major, .minor = base.minor + 1, .patch = 0 },
        };
        return compareCore(v, upper) == .lt;
    }
};

/// Disjunction (`||`) of conjunction branches (whitespace/comma-separated comparators).
/// Self-owning: all `Comparator.version.pre`/`.build` slices borrow `self.raw`.
pub const Range = struct {
    branches: []const []const Comparator,
    /// Owned trimmed range expression; backs all `Comparator` prerelease/build slices.
    raw: []const u8,

    pub const ParseError = error{
        EmptyRange,
        InvalidComparator,
        InvalidVersion,
        OutOfMemory,
    };

    pub fn parse(gpa: Allocator, input: []const u8) ParseError!Range {
        const trimmed = std.mem.trim(u8, input, " \t\r\n");
        if (trimmed.len == 0) return error.EmptyRange;

        // Allocate `raw_copy` before parsing so `Version.parse` slices (`pre`/`build`) live in `self.raw`.
        const raw_copy = try gpa.dupe(u8, trimmed);
        errdefer gpa.free(raw_copy);

        var branches: std.ArrayList([]const Comparator) = .empty;
        errdefer {
            for (branches.items) |b| gpa.free(b);
            branches.deinit(gpa);
        }

        var or_it = std.mem.splitSequence(u8, raw_copy, "||");
        while (or_it.next()) |branch_raw| {
            const branch_trim = std.mem.trim(u8, branch_raw, " \t\r\n");
            if (branch_trim.len == 0) return error.InvalidComparator;

            const comps = try parseBranch(gpa, branch_trim);
            try branches.append(gpa, comps);
        }

        return .{
            .branches = try branches.toOwnedSlice(gpa),
            .raw = raw_copy,
        };
    }

    pub fn deinit(self: *const Range, gpa: Allocator) void {
        for (self.branches) |b| gpa.free(b);
        gpa.free(self.branches);
        gpa.free(self.raw);
    }

    /// Standard SemVer range matching: prerelease versions only match a branch that explicitly
    /// names a prerelease on the same `(major, minor, patch)`.
    pub fn matches(self: Range, v: Version) bool {
        return self.matchesOpts(v, false);
    }

    /// Range matching that allows prereleases (e.g. Zig `0.17.1-dev.42` toolchains and security advisories)
    /// while non-prerelease upper bounds (`< 0.18.0`, `~0.17.0`, `^0.17.0`) still exclude `0.18.0-dev.*`.
    pub fn matchesIncludingPrerelease(self: Range, v: Version) bool {
        return self.matchesOpts(v, true);
    }

    /// Derives the exact closed minimum version required by this range, suitable for projecting
    /// `rig.zon`'s `.zig_version` onto Zig's `.minimum_zig_version` field.
    /// Returns `null` when any branch has no closed lower bound (e.g. `*`, `<0.18.0`, `>0.17.0`)
    /// or excludes its own candidate bound (e.g. `>=0.17.0 !=0.17.0`).
    pub fn minimumVersion(self: Range) ?Version {
        if (self.branches.len == 0) return null;
        var overall_min: ?Version = null;
        for (self.branches) |branch| {
            var branch_min: ?Version = null;
            for (branch) |comp| {
                const lb: ?Version = switch (comp.op) {
                    .gte, .eq, .caret, .tilde => comp.version,
                    .any, .neq, .gt, .lt, .lte => null,
                };
                if (lb) |v| {
                    if (branch_min == null or compare(v, branch_min.?) == .gt) {
                        branch_min = v;
                    }
                }
            }
            const bmin = branch_min orelse return null;
            for (branch) |comp| {
                if (!comp.matches(bmin)) return null;
            }
            if (overall_min == null or compare(bmin, overall_min.?) == .lt) {
                overall_min = bmin;
            }
        }
        return overall_min;
    }

    fn matchesOpts(self: Range, v: Version, include_prerelease: bool) bool {
        for (self.branches) |branch| {
            if (v.pre != null and !include_prerelease and !branchAllowsPrerelease(branch, v)) {
                continue;
            }
            var all_ok = true;
            for (branch) |comp| {
                if (!comp.matches(v)) {
                    all_ok = false;
                    break;
                }
            }
            if (all_ok) return true;
        }
        return false;
    }
};

fn branchAllowsPrerelease(branch: []const Comparator, v: Version) bool {
    for (branch) |comp| {
        if (comp.op != .any and comp.op != .neq and comp.version.pre != null and compareCore(comp.version, v) == .eq) {
            return true;
        }
    }
    return false;
}

pub fn compare(a: Version, b: Version) std.math.Order {
    return a.order(b);
}

/// Compares only `(major, minor, patch)` so prereleases like `2.0.0-alpha` do not leak under `< 2.0.0`.
pub fn compareCore(a: Version, b: Version) std.math.Order {
    if (a.major != b.major) return std.math.order(a.major, b.major);
    if (a.minor != b.minor) return std.math.order(a.minor, b.minor);
    return std.math.order(a.patch, b.patch);
}

/// Parses a SemVer tag with optional leading `v`/`V` prefix (accepts `v1.2` and `v1.2.3`, rejects wildcards).
/// Note: returned `Version.pre` and `Version.build` slices borrow `tag`.
pub fn parseTagVersion(tag: []const u8) ?Version {
    const trimmed = std.mem.trim(u8, tag, " \t\r\n");
    const body = if (trimmed.len > 1 and (trimmed[0] == 'v' or trimmed[0] == 'V'))
        trimmed[1..]
    else
        trimmed;
    const parsed = parseFlexibleVersion(body) orelse return null;
    return switch (parsed) {
        .exact => |v| v,
        .partial_minor => |v| v,
        .partial_major, .wildcard_minor, .wildcard_major, .wildcard_any => null,
    };
}

fn parseBranch(gpa: Allocator, branch: []const u8) Range.ParseError![]const Comparator {
    // Reject misplaced commas (e.g. `>= , 1.0.0`, `, ^1.0.0`, `1.0.0, -, 2.0.0`) by splitting on `,` first.
    const has_comma = std.mem.findScalar(u8, branch, ',') != null;
    if (!has_comma) {
        var ws_tokens: std.ArrayList([]const u8) = .empty;
        defer ws_tokens.deinit(gpa);
        var tok_it = std.mem.tokenizeAny(u8, branch, " \t\r\n");
        while (tok_it.next()) |tok| try ws_tokens.append(gpa, tok);
        if (ws_tokens.items.len == 0) return error.InvalidComparator;

        // Hyphen range: `<low> - <high>` -> `>=<low> <=<high>`.
        if (ws_tokens.items.len == 3 and std.mem.eql(u8, ws_tokens.items[1], "-")) {
            const low = parseFlexibleVersion(ws_tokens.items[0]) orelse return error.InvalidVersion;
            const high = parseFlexibleVersion(ws_tokens.items[2]) orelse return error.InvalidVersion;

            var comps: std.ArrayList(Comparator) = .empty;
            errdefer comps.deinit(gpa);

            switch (low) {
                .wildcard_any => {},
                else => try comps.append(gpa, .{ .op = .gte, .version = low.version(), .precision = low.precision() }),
            }
            switch (high) {
                .wildcard_any => {},
                .exact => |v| try comps.append(gpa, .{ .op = .lte, .version = v, .precision = .patch }),
                .partial_minor, .wildcard_minor => {
                    const v = high.version();
                    try comps.append(gpa, .{ .op = .lte, .version = v, .precision = .minor });
                },
                .partial_major, .wildcard_major => {
                    const v = high.version();
                    try comps.append(gpa, .{ .op = .lte, .version = v, .precision = .major });
                },
            }
            if (comps.items.len == 0) try comps.append(gpa, .{ .op = .any });
            return comps.toOwnedSlice(gpa);
        }
    }

    var comps: std.ArrayList(Comparator) = .empty;
    errdefer comps.deinit(gpa);

    var seg_it = std.mem.splitScalar(u8, branch, ',');
    while (seg_it.next()) |seg_raw| {
        const seg = std.mem.trim(u8, seg_raw, " \t\r\n");
        if (seg.len == 0) return error.InvalidComparator;

        var seg_tokens: std.ArrayList([]const u8) = .empty;
        defer seg_tokens.deinit(gpa);
        var tok_it = std.mem.tokenizeAny(u8, seg, " \t\r\n");
        while (tok_it.next()) |tok| try seg_tokens.append(gpa, tok);

        var i: usize = 0;
        while (i < seg_tokens.items.len) : (i += 1) {
            const tok = seg_tokens.items[i];
            if (parseOpPrefix(tok)) |op_and_rest| {
                // Allow whitespace between operator and version (e.g. `>= 0.16.0`, `^ 1.2.0`).
                if (op_and_rest[1].len == 0) {
                    if (i + 1 >= seg_tokens.items.len) return error.InvalidComparator;
                    i += 1;
                    try appendComparator(gpa, &comps, op_and_rest[0], seg_tokens.items[i]);
                } else {
                    try appendComparator(gpa, &comps, op_and_rest[0], op_and_rest[1]);
                }
                continue;
            }

            if (isWildcardSegment(tok)) {
                try comps.append(gpa, .{ .op = .any });
                continue;
            }

            try appendComparator(gpa, &comps, .eq, tok);
        }
    }

    if (comps.items.len == 0) return error.InvalidComparator;
    return comps.toOwnedSlice(gpa);
}

fn appendComparator(
    gpa: Allocator,
    out: *std.ArrayList(Comparator),
    op: Op,
    ver_str: []const u8,
) Range.ParseError!void {
    const parsed = parseFlexibleVersion(ver_str) orelse return error.InvalidVersion;
    switch (parsed) {
        .wildcard_any => {
            if (op != .eq) return error.InvalidComparator;
            try out.append(gpa, .{ .op = .any });
            return;
        },
        .wildcard_major, .wildcard_minor => {
            if (op != .eq and op != .neq) return error.InvalidComparator;
        },
        .exact, .partial_minor, .partial_major => {},
    }
    try out.append(gpa, .{
        .op = op,
        .version = parsed.version(),
        .precision = parsed.precision(),
    });
}

fn parseOpPrefix(tok: []const u8) ?struct { Op, []const u8 } {
    if (std.mem.startsWith(u8, tok, ">=")) return .{ .gte, tok[2..] };
    if (std.mem.startsWith(u8, tok, "<=")) return .{ .lte, tok[2..] };
    if (std.mem.startsWith(u8, tok, "!=")) return .{ .neq, tok[2..] };
    if (std.mem.startsWith(u8, tok, ">")) return .{ .gt, tok[1..] };
    if (std.mem.startsWith(u8, tok, "<")) return .{ .lt, tok[1..] };
    if (std.mem.startsWith(u8, tok, "^")) return .{ .caret, tok[1..] };
    if (std.mem.startsWith(u8, tok, "~")) return .{ .tilde, tok[1..] };
    if (std.mem.startsWith(u8, tok, "=")) return .{ .eq, tok[1..] };
    return null;
}

const FlexibleVersion = union(enum) {
    exact: Version,
    partial_minor: Version,
    partial_major: Version,
    wildcard_minor: Version,
    wildcard_major: Version,
    wildcard_any,

    fn version(self: FlexibleVersion) Version {
        return switch (self) {
            .exact, .partial_minor, .partial_major, .wildcard_minor, .wildcard_major => |v| v,
            .wildcard_any => .{ .major = 0, .minor = 0, .patch = 0 },
        };
    }

    fn precision(self: FlexibleVersion) Precision {
        return switch (self) {
            .exact => .patch,
            .partial_minor, .wildcard_minor => .minor,
            .partial_major, .wildcard_major, .wildcard_any => .major,
        };
    }
};

fn isWildcardSegment(s: []const u8) bool {
    return std.mem.eql(u8, s, "*") or std.mem.eql(u8, s, "x") or std.mem.eql(u8, s, "X");
}

/// Strict SemVer numeric identifier: `"0"` or `[1-9][0-9]*` (rejects leading zeros, signs, underscores).
fn parseStrictUint(s: []const u8) ?usize {
    if (s.len == 0) return null;
    if (s.len > 1 and s[0] == '0') return null;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    return std.fmt.parseInt(usize, s, 10) catch null;
}

/// Accepts `1`, `1.2`, `1.x`, `1.2.*`, `*`, or full `1.2.3-pre+build`.
fn parseFlexibleVersion(s: []const u8) ?FlexibleVersion {
    if (isWildcardSegment(s)) return .wildcard_any;
    if (Version.parse(s)) |v| return .{ .exact = v } else |_| {}

    var parts = std.mem.splitScalar(u8, s, '.');
    const major_s = parts.next() orelse return null;
    const major = parseStrictUint(major_s) orelse return null;
    const minor_s = parts.next() orelse {
        return .{ .partial_major = .{ .major = major, .minor = 0, .patch = 0 } };
    };
    if (isWildcardSegment(minor_s)) {
        if (parts.next()) |p| if (!isWildcardSegment(p)) return null;
        if (parts.next() != null) return null;
        return .{ .wildcard_major = .{ .major = major, .minor = 0, .patch = 0 } };
    }
    const minor = parseStrictUint(minor_s) orelse return null;
    const patch_s = parts.next() orelse {
        return .{ .partial_minor = .{ .major = major, .minor = minor, .patch = 0 } };
    };
    if (isWildcardSegment(patch_s) and parts.next() == null) {
        return .{ .wildcard_minor = .{ .major = major, .minor = minor, .patch = 0 } };
    }
    return null;
}

test "Range owns prerelease slices after input buffer is freed" {
    const gpa = std.testing.allocator;
    const owned_input = try gpa.dupe(u8, "^0.17.1-alpha.1+build.9");
    const r = try Range.parse(gpa, owned_input);
    // Free original input immediately to catch dangling slices under SafeAllocator.
    gpa.free(owned_input);
    defer r.deinit(gpa);

    try std.testing.expect(r.matches(try Version.parse("0.17.1-alpha.2")));
    try std.testing.expect(r.matches(try Version.parse("0.17.1")));
    try std.testing.expect(!r.matches(try Version.parse("0.17.2-alpha.1")));
}

test "caret, tilde, and prerelease isolation" {
    const gpa = std.testing.allocator;

    const r_caret = try Range.parse(gpa, "^0.17.0");
    defer r_caret.deinit(gpa);
    try std.testing.expect(r_caret.matches(try Version.parse("0.17.0")));
    try std.testing.expect(r_caret.matches(try Version.parse("0.17.9")));
    try std.testing.expect(!r_caret.matches(try Version.parse("0.17.1-alpha.1")));
    try std.testing.expect(!r_caret.matches(try Version.parse("0.18.0-alpha")));
    try std.testing.expect(!r_caret.matches(try Version.parse("0.18.0")));
    try std.testing.expect(!r_caret.matches(try Version.parse("0.16.9")));

    const r_patch_caret = try Range.parse(gpa, "^0.0.3");
    defer r_patch_caret.deinit(gpa);
    try std.testing.expect(r_patch_caret.matches(try Version.parse("0.0.3")));
    try std.testing.expect(!r_patch_caret.matches(try Version.parse("0.0.4")));

    const r_tilde = try Range.parse(gpa, "~1");
    defer r_tilde.deinit(gpa);
    try std.testing.expect(r_tilde.matches(try Version.parse("1.9.0")));
    try std.testing.expect(!r_tilde.matches(try Version.parse("2.0.0")));

    const r_zig = try Range.parse(gpa, ">= 0.16, < 0.18.0, != 0.17.0");
    defer r_zig.deinit(gpa);
    try std.testing.expect(r_zig.matchesIncludingPrerelease(try Version.parse("0.17.1-dev.42")));
    try std.testing.expect(!r_zig.matches(try Version.parse("0.17.0")));
    try std.testing.expect(!r_zig.matchesIncludingPrerelease(try Version.parse("0.18.0")));
    try std.testing.expect(!r_zig.matchesIncludingPrerelease(try Version.parse("0.18.0-dev.1")));

    // Major > 0 caret/tilde and `!=` prerelease isolation regression.
    const r_major = try Range.parse(gpa, "^1.2.3");
    defer r_major.deinit(gpa);
    try std.testing.expect(r_major.matches(try Version.parse("1.9.0")));
    try std.testing.expect(!r_major.matches(try Version.parse("2.0.0")));

    const r_tilde_patch = try Range.parse(gpa, "~1.2.3");
    defer r_tilde_patch.deinit(gpa);
    try std.testing.expect(r_tilde_patch.matches(try Version.parse("1.2.9")));
    try std.testing.expect(!r_tilde_patch.matches(try Version.parse("1.3.0")));

    const r_neq_pre = try Range.parse(gpa, "!= 1.0.0-alpha");
    defer r_neq_pre.deinit(gpa);
    try std.testing.expect(!r_neq_pre.matches(try Version.parse("1.0.0-beta")));
    try std.testing.expect(r_neq_pre.matches(try Version.parse("1.0.0")));
}

test "partial precision >, <=, wildcards, and hyphen ranges" {
    const gpa = std.testing.allocator;

    const r_gt = try Range.parse(gpa, "> 1.2");
    defer r_gt.deinit(gpa);
    try std.testing.expect(!r_gt.matches(try Version.parse("1.2.9")));
    try std.testing.expect(r_gt.matches(try Version.parse("1.3.0")));

    const r_lte = try Range.parse(gpa, "<= 1.2");
    defer r_lte.deinit(gpa);
    try std.testing.expect(r_lte.matches(try Version.parse("1.2.9")));
    try std.testing.expect(!r_lte.matches(try Version.parse("1.3.0")));

    const r_wild = try Range.parse(gpa, "1.2.x || 2.0.0 - 2.3");
    defer r_wild.deinit(gpa);
    try std.testing.expect(r_wild.matches(try Version.parse("1.2.8")));
    try std.testing.expect(!r_wild.matches(try Version.parse("1.3.0")));
    try std.testing.expect(r_wild.matches(try Version.parse("2.3.9")));
    try std.testing.expect(!r_wild.matches(try Version.parse("2.4.0")));

    const r_hyphen_any = try Range.parse(gpa, "1.0.0 - *");
    defer r_hyphen_any.deinit(gpa);
    try std.testing.expect(!r_hyphen_any.matches(try Version.parse("0.9.9")));
    try std.testing.expect(r_hyphen_any.matches(try Version.parse("9.0.0")));

    try std.testing.expectError(error.InvalidComparator, Range.parse(gpa, "!= *"));
    try std.testing.expectError(error.EmptyRange, Range.parse(gpa, "   "));
    try std.testing.expectError(error.InvalidComparator, Range.parse(gpa, "^1.0.0 || "));
    try std.testing.expectError(error.InvalidComparator, Range.parse(gpa, ">="));
    try std.testing.expectError(error.InvalidVersion, Range.parse(gpa, "^abc"));
    try std.testing.expectError(error.InvalidVersion, Range.parse(gpa, "01.2"));
    try std.testing.expectError(error.InvalidComparator, Range.parse(gpa, ">= , 1.0.0"));
    try std.testing.expectError(error.InvalidComparator, Range.parse(gpa, ", ^1.0.0"));
    try std.testing.expectError(error.InvalidVersion, Range.parse(gpa, "1.0.0, -, 2.0.0"));
}

test "Range.minimumVersion derives closed lower bounds and rejects open or unbounded ranges" {
    const gpa = std.testing.allocator;

    const cases = [_]struct { expr: []const u8, expected: ?[]const u8 }{
        .{ .expr = "0.17.0", .expected = "0.17.0" },
        .{ .expr = ">=0.17.0", .expected = "0.17.0" },
        .{ .expr = "~0.17.0", .expected = "0.17.0" },
        .{ .expr = "^0.17.1", .expected = "0.17.1" },
        .{ .expr = "0.17.x", .expected = "0.17.0" },
        .{ .expr = ">=0.17.0 <0.18.0", .expected = "0.17.0" },
        .{ .expr = "0.16.1 - 0.17.5", .expected = "0.16.1" },
        .{ .expr = "~0.16.1 || ~0.17.0", .expected = "0.16.1" },
        .{ .expr = ">=0.17.0-dev.100 <0.18.0", .expected = "0.17.0-dev.100" },
        .{ .expr = "*", .expected = null },
        .{ .expr = "<0.18.0", .expected = null },
        .{ .expr = ">0.17.0", .expected = null },
        .{ .expr = ">=0.17.0 !=0.17.0", .expected = null },
        .{ .expr = "~0.17.0 || <0.16.0", .expected = null },
    };

    for (cases) |c| {
        const r = try Range.parse(gpa, c.expr);
        defer r.deinit(gpa);
        const min_v = r.minimumVersion();
        if (c.expected) |exp| {
            const actual = try gpa.print("{f}", .{min_v.?});
            defer gpa.free(actual);
            try std.testing.expectEqualStrings(exp, actual);
        } else {
            try std.testing.expect(min_v == null);
        }
    }

    // Toolchain prerelease semantics: `~0.17.0` accepts `0.17.1-dev.42` and rejects `0.18.0-dev.1`.
    const r_017 = try Range.parse(gpa, "~0.17.0");
    defer r_017.deinit(gpa);
    try std.testing.expect(!r_017.matchesIncludingPrerelease(try Version.parse("0.17.0-dev.1")));
    try std.testing.expect(r_017.matchesIncludingPrerelease(try Version.parse("0.17.1-dev.42")));
    try std.testing.expect(!r_017.matchesIncludingPrerelease(try Version.parse("0.18.0-dev.1")));
}

test "parseTagVersion accepts strict tags and rejects wildcards or leading zeros" {
    try std.testing.expectEqual(@as(usize, 20), parseTagVersion("v0.20.1").?.minor);
    try std.testing.expectEqual(@as(usize, 2), parseTagVersion("V1.2").?.minor);
    try std.testing.expect(parseTagVersion("v1") == null);
    try std.testing.expect(parseTagVersion("v1.2.x") == null);
    try std.testing.expect(parseTagVersion("v1.2.*") == null);
    try std.testing.expect(parseTagVersion("v01.2") == null);
    try std.testing.expect(parseTagVersion("nightly") == null);
}
