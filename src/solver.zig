//! Dependency solver using MRV branching, conflict-directed backjumping (CBJ),
//! nogood clause learning, and conflict traces.
//!
//! Package identity is scoped by `(registry, name)` and anchored by `fingerprint` lineage;
//! Zig compiler compatibility (`.zig_version` SemVer range) is a first-class constraint.

const std = @import("std");
const Allocator = std.mem.Allocator;
const semver = @import("semver.zig");
const hash_mod = @import("hash.zig");

pub const DepRequirement = struct {
    name: []const u8,
    range: []const u8,
    registry: []const u8 = "default",
    lazy: bool = false,
    fingerprint: ?hash_mod.Fingerprint = null,
};

pub const Candidate = struct {
    name: []const u8,
    version: semver.Version,
    version_raw: []const u8,
    fingerprint: ?hash_mod.Fingerprint = null,
    zig_hash: []const u8,
    zig_version: ?[]const u8 = null,
    yanked: bool = false,
    license: ?[]const u8 = null,
    registry: []const u8 = "default",
    url: []const u8,
    urls: []const []const u8 = &.{},
    deps: []const DepRequirement = &.{},
};

pub const OverrideRule = struct {
    name: []const u8,
    version: semver.Version,
    registry: ?[]const u8 = null,
    fingerprint: ?hash_mod.Fingerprint = null,
};

pub const PinnedPackage = struct {
    name: []const u8,
    registry: []const u8 = "default",
    zig_hash: []const u8,
};

pub const Preference = enum {
    /// Minimal Version Selection: prefer pinned version, otherwise oldest compatible release.
    mvs,
    /// Newest-first (default): prefer pinned lockfile version when present, otherwise newest compatible release.
    newest,
};

pub const SolveRequest = struct {
    target_zig_version: semver.Version,
    root_deps: []const DepRequirement,
    overrides: []const OverrideRule = &.{},
    /// Optional lockfile pins tried first under both `.newest` and `.mvs` to avoid unintended churn.
    pinned: []const PinnedPackage = &.{},
    preference: Preference = .newest,
    allow_yanked: bool = false,
    /// Step budget preventing runaway search on adversarial graphs.
    max_steps: usize = 50_000,
};

/// In-memory package catalog queried by the pure solver.
pub const Catalog = struct {
    candidates: []const Candidate,

    pub fn versionsFor(self: Catalog, gpa: Allocator, registry: []const u8, pkg_name: []const u8) Allocator.Error![]Candidate {
        var list: std.ArrayList(Candidate) = .empty;
        for (self.candidates) |c| {
            if (std.mem.eql(u8, c.name, pkg_name) and std.mem.eql(u8, c.registry, registry)) {
                try list.append(gpa, c);
            }
        }
        return list.toOwnedSlice(gpa);
    }
};

pub const ResolvedPackage = struct {
    candidate: Candidate,
    lazy: bool,
};

pub const SolveOutcome = union(enum) {
    ok: Solution,
    conflict: ConflictReport,

    pub fn deinit(self: *SolveOutcome, gpa: Allocator) void {
        switch (self.*) {
            .ok => |*s| s.deinit(gpa),
            .conflict => |*c| c.deinit(gpa),
        }
        self.* = undefined;
    }
};

/// Self-owned resolution result: all strings, slices, and version prerelease/build tags live inside `arena_state`.
pub const Solution = struct {
    packages: []const ResolvedPackage,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *Solution, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }

    pub fn find(self: *const Solution, name: []const u8) ?ResolvedPackage {
        for (self.packages) |p| {
            if (std.mem.eql(u8, p.candidate.name, name)) return p;
        }
        return null;
    }

    /// Returns the unique match for `name` only when no other registry provides the same name.
    pub fn findUnique(self: *const Solution, name: []const u8) ?ResolvedPackage {
        var found: ?ResolvedPackage = null;
        for (self.packages) |p| {
            if (std.mem.eql(u8, p.candidate.name, name)) {
                if (found != null) return null;
                found = p;
            }
        }
        return found;
    }

    pub fn findScoped(self: *const Solution, registry: []const u8, name: []const u8) ?ResolvedPackage {
        for (self.packages) |p| {
            if (std.mem.eql(u8, p.candidate.name, name) and std.mem.eql(u8, p.candidate.registry, registry)) return p;
        }
        return null;
    }
};

pub const ConflictReport = struct {
    explanation: []const u8,
    package_name: []const u8,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *ConflictReport, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

const KeyParts = struct {
    registry: []const u8,
    name: []const u8,
};

const KeyPartsContext = struct {
    pub fn hash(_: KeyPartsContext, k: KeyParts) u64 {
        var h = std.hash.Wyhash.init(0);
        h.update(k.registry);
        h.update(&.{0});
        h.update(k.name);
        return h.final();
    }
    pub fn eql(_: KeyPartsContext, a: KeyParts, b: KeyParts) bool {
        return std.mem.eql(u8, a.registry, b.registry) and std.mem.eql(u8, a.name, b.name);
    }
};

const ActiveConstraint = struct {
    requirer: []const u8,
    requirer_level: usize,
    range: semver.Range,
    fingerprint: ?hash_mod.Fingerprint,
    /// Whether this specific dependency edge was declared `.lazy = true` (independent of parent's dynamic laziness).
    dep_lazy: bool,
};

const Decision = struct {
    key: []const u8,
    level: usize,
    candidate: Candidate,
    lazy: bool,
};

/// Learned incompatibility clause: assigning all terms simultaneously leads to a conflict.
const NogoodTerm = struct {
    pkg_key: []const u8,
    zig_hash: []const u8,
};

const LearnedNogood = struct {
    terms: []const NogoodTerm,
};

const BacktrackResult = union(enum) {
    solved,
    /// Unique involved decision levels (`> 0`); empty means unsatisfiable at root. Caller frees slice.
    conflict: []usize,
};

/// Solves a dependency graph under `(registry, name)`, SemVer, `zig_version`, `fingerprint`, and `overrides`.
pub fn solve(gpa: Allocator, catalog: Catalog, req: SolveRequest) !SolveOutcome {
    // Keep transient search allocations (requirer strings, nogoods, traces) in `scratch`
    // so successful `Solution` arenas never retain dead-end backtracking garbage.
    var scratch_inst: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_inst.deinit();
    const scratch = scratch_inst.allocator();

    var out_arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer out_arena_inst.deinit();
    const out_arena = out_arena_inst.allocator();

    var state: SolverState = .{
        .gpa = gpa,
        .arena = scratch,
        .catalog = catalog,
        .req = req,
        .catalog_index = .empty,
        .zig_compat_cache = .empty,
        .decisions = .empty,
        .constraints = .empty,
        .key_parts = .empty,
        .parts_to_key = .empty,
        .nogoods = .empty,
        .conflict_trace = .empty,
        .last_conflict_pkg = "",
        .last_conflict_reason = "",
        .steps = 0,
        .step_limit_hit = false,
    };
    defer state.deinit();
    try state.buildCatalogIndex();

    for (req.root_deps) |d| {
        const range = semver.Range.parse(gpa, d.range) catch {
            const msg = try out_arena.print("Dependency resolution failed:\ninvalid version range '{s}' on root dependency '{s}'\n", .{
                d.range, d.name,
            });
            return .{ .conflict = .{
                .explanation = msg,
                .package_name = try out_arena.dupe(u8, d.name),
                .arena_state = out_arena_inst.state,
            } };
        };
        var range_owned = true;
        errdefer if (range_owned) range.deinit(gpa);

        const key = try state.internKey(d.registry, d.name);
        try state.addConstraint(key, .{
            .requirer = "root",
            .requirer_level = 0,
            .range = range,
            .fingerprint = d.fingerprint,
            .dep_lazy = d.lazy,
        });
        range_owned = false;
    }

    const res = try state.search(1);
    switch (res) {
        .solved => {
            var resolved: std.ArrayList(ResolvedPackage) = .empty;
            for (state.decisions.items) |dec| {
                try resolved.append(out_arena, .{
                    .candidate = try cloneCandidate(out_arena, dec.candidate),
                    .lazy = dec.lazy,
                });
            }
            std.mem.sortUnstable(ResolvedPackage, resolved.items, {}, struct {
                fn lessThan(_: void, a: ResolvedPackage, b: ResolvedPackage) bool {
                    const name_ord = std.mem.order(u8, a.candidate.name, b.candidate.name);
                    if (name_ord != .eq) return name_ord == .lt;
                    return std.mem.lessThan(u8, a.candidate.registry, b.candidate.registry);
                }
            }.lessThan);
            return .{ .ok = .{
                .packages = try resolved.toOwnedSlice(out_arena),
                .arena_state = out_arena_inst.state,
            } };
        },
        .conflict => |levels| {
            gpa.free(levels);
            const explanation = try state.formatExplanation(out_arena);
            return .{ .conflict = .{
                .explanation = explanation,
                .package_name = try out_arena.dupe(u8, state.last_conflict_pkg),
                .arena_state = out_arena_inst.state,
            } };
        },
    }
}

const SolverState = struct {
    gpa: Allocator,
    arena: Allocator,
    catalog: Catalog,
    req: SolveRequest,
    catalog_index: std.HashMapUnmanaged(KeyParts, std.ArrayList(Candidate), KeyPartsContext, 80),
    zig_compat_cache: std.StringHashMapUnmanaged(bool),
    decisions: std.ArrayList(Decision),
    constraints: std.StringHashMapUnmanaged(std.ArrayList(ActiveConstraint)),
    key_parts: std.StringHashMapUnmanaged(KeyParts),
    parts_to_key: std.HashMapUnmanaged(KeyParts, []const u8, KeyPartsContext, 80),
    nogoods: std.ArrayList(LearnedNogood),
    conflict_trace: std.ArrayList([]const u8),
    last_conflict_pkg: []const u8,
    last_conflict_reason: []const u8,
    steps: usize,
    step_limit_hit: bool,

    fn buildCatalogIndex(self: *SolverState) Allocator.Error!void {
        for (self.catalog.candidates) |cand| {
            const key: KeyParts = .{ .registry = cand.registry, .name = cand.name };
            const gop = try self.catalog_index.getOrPut(self.gpa, key);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(self.gpa, cand);

            if (cand.zig_version) |zv| {
                const zgop = try self.zig_compat_cache.getOrPut(self.arena, zv);
                if (!zgop.found_existing) {
                    const ok = if (semver.Range.parse(self.gpa, zv)) |r| blk: {
                        defer r.deinit(self.gpa);
                        break :blk r.matchesIncludingPrerelease(self.req.target_zig_version);
                    } else |_| false;
                    zgop.value_ptr.* = ok;
                }
            }
        }
    }

    fn candidatesFor(self: *const SolverState, parts: KeyParts) []const Candidate {
        return if (self.catalog_index.getPtr(parts)) |list| list.items else &.{};
    }

    fn deinit(self: *SolverState) void {
        var idx_it = self.catalog_index.valueIterator();
        while (idx_it.next()) |list| list.deinit(self.gpa);
        self.catalog_index.deinit(self.gpa);
        self.decisions.deinit(self.gpa);
        var it = self.constraints.valueIterator();
        while (it.next()) |list| {
            for (list.items) |*c| c.range.deinit(self.gpa);
            list.deinit(self.gpa);
        }
        self.constraints.deinit(self.gpa);
        self.key_parts.deinit(self.gpa);
        self.parts_to_key.deinit(self.gpa);
        self.nogoods.deinit(self.gpa);
        self.conflict_trace.deinit(self.gpa);
    }

    fn internKey(self: *SolverState, registry: []const u8, name: []const u8) ![]const u8 {
        const lookup: KeyParts = .{ .registry = registry, .name = name };
        if (self.parts_to_key.get(lookup)) |existing| return existing;

        const owned_parts: KeyParts = .{
            .registry = try self.arena.dupe(u8, registry),
            .name = try self.arena.dupe(u8, name),
        };
        // Separator `\x1f` guarantees collision-free unique display/internal keys if a name contains `/`.
        var key = if (std.mem.eql(u8, registry, "default"))
            owned_parts.name
        else
            try self.arena.print("{s}/{s}", .{ owned_parts.registry, owned_parts.name });
        if (self.key_parts.contains(key)) {
            key = try self.arena.print("{s}\x1f{s}", .{ owned_parts.registry, owned_parts.name });
        }

        try self.key_parts.put(self.gpa, key, owned_parts);
        try self.parts_to_key.put(self.gpa, owned_parts, key);
        return key;
    }

    fn addConstraint(self: *SolverState, pkg_key: []const u8, c: ActiveConstraint) !void {
        const gop = try self.constraints.getOrPut(self.gpa, pkg_key);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(self.gpa, c);
    }

    fn popConstraints(self: *SolverState, pkg_key: []const u8, count: usize) void {
        if (self.constraints.getPtr(pkg_key)) |list| {
            var i: usize = 0;
            while (i < count and list.items.len > 0) : (i += 1) {
                var removed = list.pop().?;
                removed.range.deinit(self.gpa);
            }
        }
    }

    fn findDecisionIdx(self: *const SolverState, pkg_key: []const u8) ?usize {
        for (self.decisions.items, 0..) |d, idx| {
            if (std.mem.eql(u8, d.key, pkg_key)) return idx;
        }
        return null;
    }

    fn decisionAtLevel(self: *const SolverState, level: usize) ?Decision {
        if (level == 0 or level > self.decisions.items.len) return null;
        const d = self.decisions.items[level - 1];
        if (d.level == level) return d;
        for (self.decisions.items) |dec| {
            if (dec.level == level) return dec;
        }
        return null;
    }

    /// Computes dynamic laziness of a constraint from its edge flag and its requirer's live lazy state.
    fn isConstraintLazy(self: *const SolverState, c: ActiveConstraint) bool {
        if (c.dep_lazy) return true;
        if (c.requirer_level == 0) return false;
        return if (self.decisionAtLevel(c.requirer_level)) |d| d.lazy else false;
    }

    fn findOverride(self: *const SolverState, parts: KeyParts) ?OverrideRule {
        // Prefer registry-exact override before wildcard (`registry == null`) override.
        var wildcard: ?OverrideRule = null;
        for (self.req.overrides) |o| {
            if (!std.mem.eql(u8, o.name, parts.name)) continue;
            if (o.registry) |r| {
                if (std.mem.eql(u8, r, parts.registry)) return o;
            } else if (wildcard == null) {
                wildcard = o;
            }
        }
        return wildcard;
    }

    fn findPinned(self: *const SolverState, parts: KeyParts) ?PinnedPackage {
        for (self.req.pinned) |p| {
            if (std.mem.eql(u8, p.name, parts.name) and std.mem.eql(u8, p.registry, parts.registry)) return p;
        }
        return null;
    }

    /// MRV + unit propagation variable selection: picks the undecided package with the fewest
    /// compatible candidates (0 triggers immediate conflict; 1 triggers unit propagation).
    fn selectNextPackage(self: *SolverState) !?[]const u8 {
        var best_key: ?[]const u8 = null;
        var best_count: usize = std.math.maxInt(usize);

        var it = self.constraints.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.items.len == 0) continue;
            const key = entry.key_ptr.*;
            if (self.findDecisionIdx(key) != null) continue;

            const count = self.countCompatibleCandidates(key, entry.value_ptr.items);
            if (count < best_count or (count == best_count and best_key != null and std.mem.lessThan(u8, key, best_key.?))) {
                best_count = count;
                best_key = key;
                if (count == 0) return key;
            }
        }
        return best_key;
    }

    fn countCompatibleCandidates(self: *const SolverState, key: []const u8, active: []const ActiveConstraint) usize {
        const parts = self.key_parts.get(key).?;
        const override_rule = self.findOverride(parts);
        var count: usize = 0;

        for (self.candidatesFor(parts)) |cand| {
            if (self.candidateRejection(key, cand, active, override_rule) == null) count += 1;
        }
        return count;
    }

    const Rejection = union(enum) {
        yanked,
        zig_version,
        override_mismatch,
        range: usize, // requirer_level of rejecting active constraint
        constraint_fingerprint: usize,
        lineage_fingerprint: usize, // level of conflicting decision
        nogood: usize, // index into self.nogoods
    };

    fn candidateRejection(
        self: *const SolverState,
        key: []const u8,
        cand: Candidate,
        active: []const ActiveConstraint,
        override_rule: ?OverrideRule,
    ) ?Rejection {
        if (cand.yanked and !self.req.allow_yanked and override_rule == null) return .yanked;
        if (!self.isZigCompatible(cand)) return .zig_version;

        if (override_rule) |ov| {
            if (semver.compare(cand.version, ov.version) != .eq) return .override_mismatch;
            if (ov.fingerprint) |ov_fp| {
                if (cand.fingerprint == null or cand.fingerprint.?.int() != ov_fp.int()) {
                    return .{ .constraint_fingerprint = 0 };
                }
            }
        } else {
            for (active) |c| {
                if (!c.range.matches(cand.version)) return .{ .range = c.requirer_level };
                if (c.fingerprint) |req_fp| {
                    if (cand.fingerprint == null or cand.fingerprint.?.int() != req_fp.int()) {
                        return .{ .constraint_fingerprint = c.requirer_level };
                    }
                }
            }
        }

        if (self.findConflictingFingerprintLevel(cand)) |lvl| return .{ .lineage_fingerprint = lvl };
        if (self.findViolatedNogoodIdx(key, cand.zig_hash)) |ng_idx| return .{ .nogood = ng_idx };
        return null;
    }

    fn findConflictingFingerprintLevel(self: *const SolverState, cand: Candidate) ?usize {
        const cand_fp = cand.fingerprint orelse return null;
        for (self.decisions.items) |d| {
            const other_fp = d.candidate.fingerprint orelse continue;
            if (other_fp.int() == cand_fp.int() and !std.mem.eql(u8, d.candidate.zig_hash, cand.zig_hash)) {
                return d.level;
            }
        }
        return null;
    }

    fn findViolatedNogoodIdx(self: *const SolverState, key: []const u8, zig_hash: []const u8) ?usize {
        for (self.nogoods.items, 0..) |ng, ng_idx| {
            var all_match = true;
            var mentions_self = false;
            for (ng.terms) |t| {
                if (std.mem.eql(u8, t.pkg_key, key)) {
                    mentions_self = true;
                    if (!std.mem.eql(u8, t.zig_hash, zig_hash)) {
                        all_match = false;
                        break;
                    }
                } else {
                    const idx = self.findDecisionIdx(t.pkg_key) orelse {
                        all_match = false;
                        break;
                    };
                    if (!std.mem.eql(u8, self.decisions.items[idx].candidate.zig_hash, t.zig_hash)) {
                        all_match = false;
                        break;
                    }
                }
            }
            if (all_match and mentions_self) return ng_idx;
        }
        return null;
    }

    fn learnConflictClause(self: *SolverState, involved_levels: []const usize) Allocator.Error!void {
        if (self.nogoods.items.len >= 512 or involved_levels.len == 0) return;

        var terms: std.ArrayList(NogoodTerm) = .empty;
        defer terms.deinit(self.gpa);

        for (self.decisions.items) |dec| {
            if (containsLevel(involved_levels, dec.level)) {
                try terms.append(self.gpa, .{
                    .pkg_key = dec.key,
                    .zig_hash = dec.candidate.zig_hash,
                });
            }
        }
        if (terms.items.len == 0) return;

        // Deduplicate identical learned clauses.
        for (self.nogoods.items) |existing| {
            if (existing.terms.len != terms.items.len) continue;
            var same = true;
            for (existing.terms, terms.items) |a, b| {
                if (!std.mem.eql(u8, a.pkg_key, b.pkg_key) or !std.mem.eql(u8, a.zig_hash, b.zig_hash)) {
                    same = false;
                    break;
                }
            }
            if (same) return;
        }

        try self.nogoods.append(self.gpa, .{
            .terms = try self.arena.dupe(NogoodTerm, terms.items),
        });
    }

    fn search(self: *SolverState, level: usize) !BacktrackResult {
        self.steps += 1;
        if (self.steps > self.req.max_steps) {
            self.step_limit_hit = true;
            try self.recordConflict("solver", "exceeded solver step budget ({d} steps); dependency constraints are too ambiguous or unsatisfiable", .{self.req.max_steps});
            return .{ .conflict = try self.gpa.alloc(usize, 0) };
        }

        const pkg_key = (try self.selectNextPackage()) orelse return .solved;
        const parts = self.key_parts.get(pkg_key).?;
        const active = self.constraints.get(pkg_key).?.items;

        var all_lazy = true;
        for (active) |c| {
            if (!self.isConstraintLazy(c)) {
                all_lazy = false;
                break;
            }
        }

        const raw_candidates = try self.gpa.dupe(Candidate, self.candidatesFor(parts));
        defer self.gpa.free(raw_candidates);

        const pinned = self.findPinned(parts);
        const SortCtx = struct { pref: Preference, pinned: ?PinnedPackage };
        std.mem.sortUnstable(Candidate, raw_candidates, SortCtx{ .pref = self.req.preference, .pinned = pinned }, struct {
            fn lessThan(ctx: SortCtx, a: Candidate, b: Candidate) bool {
                if (ctx.pinned) |p| {
                    const a_pin = std.mem.eql(u8, a.zig_hash, p.zig_hash);
                    const b_pin = std.mem.eql(u8, b.zig_hash, p.zig_hash);
                    if (a_pin != b_pin) return a_pin;
                }
                const ord = semver.compare(a.version, b.version);
                if (ord != .eq) {
                    return switch (ctx.pref) {
                        .mvs => ord == .lt,
                        .newest => ord == .gt,
                    };
                }
                return std.mem.lessThan(u8, a.zig_hash, b.zig_hash);
            }
        }.lessThan);

        const override_rule = self.findOverride(parts);
        var tried_count: usize = 0;
        var zig_rejected: usize = 0;
        var range_rejected: usize = 0;
        var fp_rejected: usize = 0;
        var ov_rejected: usize = 0;

        // Union of all earlier decision levels (< level) that caused every tried/filtered candidate at `level` to fail.
        var combined_levels: std.ArrayList(usize) = .empty;
        defer combined_levels.deinit(self.gpa);

        // Always include the levels that introduced `pkg_key` itself when no candidates exist at all.
        if (raw_candidates.len == 0) {
            for (active) |c| {
                if (c.requirer_level > 0 and c.requirer_level < level) {
                    try insertLevel(self.gpa, &combined_levels, c.requirer_level);
                }
            }
        }

        for (raw_candidates) |cand| {
            if (self.candidateRejection(pkg_key, cand, active, override_rule)) |rej| {
                switch (rej) {
                    .zig_version => zig_rejected += 1,
                    .override_mismatch => ov_rejected += 1,
                    .yanked => {},
                    .range => |req_lvl| {
                        range_rejected += 1;
                        if (req_lvl > 0 and req_lvl < level) try insertLevel(self.gpa, &combined_levels, req_lvl);
                    },
                    .constraint_fingerprint => |req_lvl| {
                        fp_rejected += 1;
                        if (req_lvl > 0 and req_lvl < level) try insertLevel(self.gpa, &combined_levels, req_lvl);
                    },
                    .lineage_fingerprint => |dec_lvl| {
                        fp_rejected += 1;
                        if (dec_lvl > 0 and dec_lvl < level) try insertLevel(self.gpa, &combined_levels, dec_lvl);
                    },
                    .nogood => |ng_idx| {
                        // A nogood excludes `cand` only because the other decisions in that nogood are active.
                        for (self.nogoods.items[ng_idx].terms) |t| {
                            if (std.mem.eql(u8, t.pkg_key, pkg_key)) continue;
                            if (self.findDecisionIdx(t.pkg_key)) |d_idx| {
                                const dl = self.decisions.items[d_idx].level;
                                if (dl > 0 and dl < level) try insertLevel(self.gpa, &combined_levels, dl);
                            }
                        }
                    },
                }
                continue;
            }

            tried_count += 1;
            try self.decisions.append(self.gpa, .{
                .key = pkg_key,
                .level = level,
                .candidate = cand,
                .lazy = all_lazy,
            });

            var pushed: std.ArrayList([]const u8) = .empty;
            defer pushed.deinit(self.gpa);
            var promoted_eager: std.ArrayList(usize) = .empty;
            defer promoted_eager.deinit(self.gpa);

            var dep_failed = false;
            for (cand.deps) |dep| {
                const dep_range = semver.Range.parse(self.gpa, dep.range) catch {
                    try self.recordConflict(
                        dep.name,
                        "{s} {s} declares invalid version range '{s}' for '{s}'",
                        .{ cand.name, cand.version_raw, dep.range, dep.name },
                    );
                    dep_failed = true;
                    break;
                };
                var range_owned = true;
                errdefer if (range_owned) dep_range.deinit(self.gpa);

                const dep_key = try self.internKey(dep.registry, dep.name);
                const dep_parts = self.key_parts.get(dep_key).?;
                const dep_lazy = all_lazy or dep.lazy;

                if (self.findDecisionIdx(dep_key)) |existing_idx| {
                    const existing = &self.decisions.items[existing_idx];
                    const dep_ov = self.findOverride(dep_parts);
                    const range_ok = dep_ov != null or dep_range.matches(existing.candidate.version);
                    const req_fp = if (dep_ov) |ov| ov.fingerprint else dep.fingerprint;
                    const fp_ok = req_fp == null or
                        (existing.candidate.fingerprint != null and existing.candidate.fingerprint.?.int() == req_fp.?.int());
                    if (!range_ok or !fp_ok) {
                        range_owned = false;
                        dep_range.deinit(self.gpa);
                        const involved = [_]usize{ existing.level, level };
                        try self.learnConflictClause(&involved);
                        if (existing.level > 0 and existing.level < level) {
                            try insertLevel(self.gpa, &combined_levels, existing.level);
                        }
                        try self.recordConflict(
                            dep_key,
                            "{s} {s} requires {s} {s}, which conflicts with already-selected {s} {s}",
                            .{ cand.name, cand.version_raw, dep_key, dep.range, existing.candidate.name, existing.candidate.version_raw },
                        );
                        dep_failed = true;
                        break;
                    }
                    if (existing.lazy and !dep_lazy) {
                        try self.promoteEagerTransitive(existing_idx, &promoted_eager);
                    }
                }
                const requirer = try self.arena.print("{s} {s}", .{ cand.name, cand.version_raw });
                try self.addConstraint(dep_key, .{
                    .requirer = requirer,
                    .requirer_level = level,
                    .range = dep_range,
                    .fingerprint = dep.fingerprint,
                    .dep_lazy = dep.lazy,
                });
                range_owned = false;
                try pushed.append(self.gpa, dep_key);
            }

            if (!dep_failed) {
                const sub = try self.search(level + 1);
                switch (sub) {
                    .solved => return .solved,
                    .conflict => |sub_levels| {
                        defer self.gpa.free(sub_levels);
                        for (promoted_eager.items) |idx| self.decisions.items[idx].lazy = true;
                        for (pushed.items) |p_key| self.popConstraints(p_key, 1);
                        _ = self.decisions.pop();
                        if (self.step_limit_hit) return .{ .conflict = try self.gpa.alloc(usize, 0) };

                        // Sound CBJ: if `level` is NOT in `sub_levels`, unwind immediately preserving full conflict set.
                        if (!containsLevel(sub_levels, level)) {
                            return .{ .conflict = try self.gpa.dupe(usize, sub_levels) };
                        }
                        for (sub_levels) |sl| {
                            if (sl > 0 and sl < level) try insertLevel(self.gpa, &combined_levels, sl);
                        }
                        continue;
                    },
                }
            }

            for (promoted_eager.items) |idx| self.decisions.items[idx].lazy = true;
            for (pushed.items) |p_key| self.popConstraints(p_key, 1);
            _ = self.decisions.pop();
        }

        // Also include requirer levels that forced `pkg_key` to be required in the first place.
        for (active) |c| {
            if (c.requirer_level > 0 and c.requirer_level < level) {
                try insertLevel(self.gpa, &combined_levels, c.requirer_level);
            }
        }
        try self.learnConflictClause(combined_levels.items);

        try self.recordExhaustedPackageConflict(pkg_key, parts, active, raw_candidates.len, tried_count, override_rule, zig_rejected, range_rejected, fp_rejected, ov_rejected);
        return .{ .conflict = try combined_levels.toOwnedSlice(self.gpa) };
    }

    fn recordExhaustedPackageConflict(
        self: *SolverState,
        pkg_key: []const u8,
        parts: KeyParts,
        active: []const ActiveConstraint,
        cand_count: usize,
        tried_count: usize,
        override_rule: ?OverrideRule,
        zig_rejected: usize,
        range_rejected: usize,
        fp_rejected: usize,
        ov_rejected: usize,
    ) !void {
        if (cand_count == 0) {
            try self.recordConflict(pkg_key, "package '{s}' was not found in registry '{s}'", .{ parts.name, parts.registry });
        } else if (override_rule != null and tried_count == 0 and ov_rejected == cand_count - zig_rejected) {
            try self.recordConflict(
                pkg_key,
                "override for '{s}' pins version {f}, which is not available (or incompatible with Zig {f}) in registry '{s}'",
                .{ pkg_key, override_rule.?.version, self.req.target_zig_version, parts.registry },
            );
        } else if (tried_count == 0 and zig_rejected > 0 and range_rejected == 0 and fp_rejected == 0) {
            try self.recordConflict(
                pkg_key,
                "no version of '{s}' is compatible with Zig {f} ({d} candidate(s) rejected by zig_version)",
                .{ pkg_key, self.req.target_zig_version, zig_rejected },
            );
        } else if (tried_count == 0 and fp_rejected > 0 and range_rejected == 0) {
            try self.recordConflict(
                pkg_key,
                "fingerprint lineage conflict on '{s}': incompatible versions share the same fingerprint or mismatch pinned fingerprint",
                .{pkg_key},
            );
        } else {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(self.gpa);
            try buf.print(self.gpa, "no version of '{s}' satisfies all active constraints:", .{pkg_key});
            for (active) |c| {
                try buf.print(self.gpa, "\n  - {s} requires {s} {s}", .{ c.requirer, pkg_key, c.range.raw });
            }
            if (zig_rejected > 0) {
                try buf.print(self.gpa, "\n  - {d} otherwise-present version(s) require a different Zig version (current: {f})", .{
                    zig_rejected, self.req.target_zig_version,
                });
            }
            try self.recordConflict(pkg_key, "{s}", .{buf.items});
        }
    }

    fn promoteEagerTransitive(self: *SolverState, start_idx: usize, promoted: *std.ArrayList(usize)) !void {
        var stack: std.ArrayList(usize) = .empty;
        defer stack.deinit(self.gpa);
        try stack.append(self.gpa, start_idx);

        while (stack.pop()) |idx| {
            if (!self.decisions.items[idx].lazy) continue;
            self.decisions.items[idx].lazy = false;
            try promoted.append(self.gpa, idx);

            const cand = self.decisions.items[idx].candidate;
            for (cand.deps) |dep| {
                if (dep.lazy) continue;
                const dep_key = try self.internKey(dep.registry, dep.name);
                if (self.findDecisionIdx(dep_key)) |child_idx| {
                    if (self.decisions.items[child_idx].lazy) {
                        try stack.append(self.gpa, child_idx);
                    }
                }
            }
        }
    }

    fn recordConflict(self: *SolverState, pkg: []const u8, comptime fmt: []const u8, args: anytype) !void {
        const msg = try self.arena.print(fmt, args);
        self.last_conflict_pkg = pkg;
        self.last_conflict_reason = msg;
        for (self.conflict_trace.items) |prev| {
            if (std.mem.eql(u8, prev, msg)) return;
        }
        if (self.conflict_trace.items.len < 16) {
            try self.conflict_trace.append(self.gpa, msg);
        }
    }

    fn formatExplanation(self: *const SolverState, out_arena: Allocator) Allocator.Error![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(out_arena);
        try out.appendSlice(out_arena, "Dependency resolution failed:\n");
        if (self.last_conflict_reason.len > 0) {
            try out.print(out_arena, "{s}\n", .{self.last_conflict_reason});
        }
        if (self.conflict_trace.items.len > 1) {
            try out.appendSlice(out_arena, "\nConflict derivation trace:\n");
            for (self.conflict_trace.items) |step| {
                try out.print(out_arena, "  * {s}\n", .{step});
            }
        }
        return out.toOwnedSlice(out_arena);
    }

    fn isZigCompatible(self: *const SolverState, cand: Candidate) bool {
        const zv = cand.zig_version orelse return true;
        return self.zig_compat_cache.get(zv) orelse false;
    }
};

fn containsLevel(levels: []const usize, target: usize) bool {
    return std.mem.findScalar(usize, levels, target) != null;
}

fn insertLevel(gpa: Allocator, levels: *std.ArrayList(usize), lvl: usize) Allocator.Error!void {
    if (!containsLevel(levels.items, lvl)) {
        try levels.append(gpa, lvl);
    }
}

fn cloneVersion(arena: Allocator, v: semver.Version) Allocator.Error!semver.Version {
    return .{
        .major = v.major,
        .minor = v.minor,
        .patch = v.patch,
        .pre = if (v.pre) |p| try arena.dupe(u8, p) else null,
        .build = if (v.build) |b| try arena.dupe(u8, b) else null,
    };
}

fn cloneCandidate(arena: Allocator, c: Candidate) Allocator.Error!Candidate {
    const ver_raw = try arena.dupe(u8, c.version_raw);
    const parsed_ver = try cloneVersion(arena, c.version);
    const urls = try arena.alloc([]const u8, c.urls.len);
    for (c.urls, 0..) |u, i| urls[i] = try arena.dupe(u8, u);
    const deps = try arena.alloc(DepRequirement, c.deps.len);
    for (c.deps, 0..) |d, i| {
        deps[i] = .{
            .name = try arena.dupe(u8, d.name),
            .range = try arena.dupe(u8, d.range),
            .registry = try arena.dupe(u8, d.registry),
            .lazy = d.lazy,
            .fingerprint = d.fingerprint,
        };
    }
    return .{
        .name = try arena.dupe(u8, c.name),
        .version = parsed_ver,
        .version_raw = ver_raw,
        .fingerprint = c.fingerprint,
        .zig_hash = try arena.dupe(u8, c.zig_hash),
        .zig_version = if (c.zig_version) |zv| try arena.dupe(u8, zv) else null,
        .yanked = c.yanked,
        .license = if (c.license) |l| try arena.dupe(u8, l) else null,
        .registry = try arena.dupe(u8, c.registry),
        .url = try arena.dupe(u8, c.url),
        .urls = urls,
        .deps = deps,
    };
}

test "solver CDCL backjumping preserves conflict level sets and never returns false UNSAT" {
    const gpa = std.testing.allocator;
    // Classic 3-level CBJ soundness test:
    // L1 picks A@1 (-> X ^1), L2 picks C@1/1.1 (-> D ^1), L3 picks D@1 (-> X ^2), L4 X conflicts on {L1, L3}.
    // Must backjump cleanly to L1 and discover the valid solution {A@2, C@1, D@1, X@2}.
    const catalog: Catalog = .{
        .candidates = &.{
            .{
                .name = "A",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "A-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .url = "https://ex/A-1.tar.gz",
                .deps = &.{.{ .name = "X", .range = "^1.0.0" }},
            },
            .{
                .name = "A",
                .version = try semver.Version.parse("2.0.0"),
                .version_raw = "2.0.0",
                .zig_hash = "A-2.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
                .url = "https://ex/A-2.tar.gz",
                .deps = &.{.{ .name = "X", .range = "^2.0.0" }},
            },
            .{
                .name = "C",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "C-1.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                .url = "https://ex/C-1.tar.gz",
                .deps = &.{.{ .name = "D", .range = "^1.0.0" }},
            },
            .{
                .name = "C",
                .version = try semver.Version.parse("1.1.0"),
                .version_raw = "1.1.0",
                .zig_hash = "C-1.1.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCD",
                .url = "https://ex/C-1.1.tar.gz",
                .deps = &.{.{ .name = "D", .range = "^1.0.0" }},
            },
            .{
                .name = "D",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "D-1.0.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                .url = "https://ex/D-1.tar.gz",
                .deps = &.{.{ .name = "X", .range = "^2.0.0" }},
            },
            .{
                .name = "X",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "X-1.0.0-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                .url = "https://ex/X-1.0.tar.gz",
            },
            .{
                .name = "X",
                .version = try semver.Version.parse("1.1.0"),
                .version_raw = "1.1.0",
                .zig_hash = "X-1.1.0-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXY",
                .url = "https://ex/X-1.1.tar.gz",
            },
            .{
                .name = "X",
                .version = try semver.Version.parse("2.0.0"),
                .version_raw = "2.0.0",
                .zig_hash = "X-2.0.0-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXZ",
                .url = "https://ex/X-2.0.tar.gz",
            },
        },
    };

    var res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "A", .range = ">=1.0.0 <3.0.0" },
            .{ .name = "C", .range = "^1.0.0" },
        },
    });
    defer res.deinit(gpa);
    try std.testing.expect(res == .ok);
    try std.testing.expectEqualStrings("2.0.0", res.ok.find("A").?.candidate.version_raw);
    try std.testing.expectEqualStrings("2.0.0", res.ok.find("X").?.candidate.version_raw);
}

test "solver converges diamond with MVS, lock pinning, newest, zig_version and yanked" {
    const gpa = std.testing.allocator;
    const fp_c = hash_mod.Fingerprint.fromInt(0x1111222233334444);

    const catalog: Catalog = .{
        .candidates = &.{
            .{
                .name = "alpha",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "alpha-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .url = "https://ex/alpha-1.0.0.tar.gz",
                .deps = &.{.{ .name = "core", .range = "^1.0.0" }},
            },
            .{
                .name = "beta",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "beta-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                .url = "https://ex/beta-1.0.0.tar.gz",
                .deps = &.{.{ .name = "core", .range = ">=1.2.0 <2.0.0" }},
            },
            .{
                .name = "core",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .fingerprint = fp_c,
                .zig_hash = "core-1.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                .zig_version = ">=0.16.0",
                .url = "https://ex/core-1.0.0.tar.gz",
            },
            .{
                .name = "core",
                .version = try semver.Version.parse("1.2.0"),
                .version_raw = "1.2.0",
                .fingerprint = fp_c,
                .zig_hash = "core-1.2.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                .zig_version = ">=0.17.0 <0.18.0",
                .url = "https://ex/core-1.2.0.tar.gz",
            },
            .{
                .name = "core",
                .version = try semver.Version.parse("1.2.5"),
                .version_raw = "1.2.5",
                .fingerprint = fp_c,
                .zig_hash = "core-1.2.5-FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                .zig_version = "~0.17.0",
                .url = "https://ex/core-1.2.5.tar.gz",
            },
            .{
                .name = "core",
                .version = try semver.Version.parse("1.2.9"),
                .version_raw = "1.2.9",
                .fingerprint = fp_c,
                .zig_hash = "core-1.2.9-GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
                .zig_version = ">=0.17.0",
                .yanked = true,
                .url = "https://ex/core-1.2.9.tar.gz",
            },
            .{
                .name = "core",
                .version = try semver.Version.parse("1.3.0"),
                .version_raw = "1.3.0",
                .fingerprint = fp_c,
                .zig_hash = "core-1.3.0-EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
                .zig_version = ">=0.18.0",
                .url = "https://ex/core-1.3.0.tar.gz",
            },
        },
    };

    var mvs_res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "alpha", .range = "^1.0.0" },
            .{ .name = "beta", .range = "^1.0.0" },
        },
        .preference = .mvs,
    });
    defer mvs_res.deinit(gpa);
    try std.testing.expect(mvs_res == .ok);
    try std.testing.expectEqualStrings("1.2.0", mvs_res.ok.find("core").?.candidate.version_raw);

    var pinned_res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "alpha", .range = "^1.0.0" },
            .{ .name = "beta", .range = "^1.0.0" },
        },
        .pinned = &.{.{
            .name = "core",
            .zig_hash = "core-1.2.5-FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        }},
        .preference = .mvs,
    });
    defer pinned_res.deinit(gpa);
    try std.testing.expect(pinned_res == .ok);
    try std.testing.expectEqualStrings("1.2.5", pinned_res.ok.find("core").?.candidate.version_raw);

    var newest_res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "alpha", .range = "^1.0.0" },
            .{ .name = "beta", .range = "^1.0.0" },
        },
        .preference = .newest,
    });
    defer newest_res.deinit(gpa);
    try std.testing.expect(newest_res == .ok);
    try std.testing.expectEqualStrings("1.2.5", newest_res.ok.find("core").?.candidate.version_raw);

    // Default `.newest` mode still honors lockfile pins to avoid unintended upgrades.
    var pinned_newest_res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "alpha", .range = "^1.0.0" },
            .{ .name = "beta", .range = "^1.0.0" },
        },
        .pinned = &.{.{
            .name = "core",
            .zig_hash = "core-1.2.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
        }},
    });
    defer pinned_newest_res.deinit(gpa);
    try std.testing.expect(pinned_newest_res == .ok);
    try std.testing.expectEqualStrings("1.2.0", pinned_newest_res.ok.find("core").?.candidate.version_raw);
}

test "solver promotes lazy packages even before child is decided and owns cloned version slices" {
    const gpa = std.testing.allocator;
    const fp_pub = hash_mod.Fingerprint.fromInt(0xaaaa1111bbbb2222);
    const fp_corp = hash_mod.Fingerprint.fromInt(0xcccc3333dddd4444);

    // Build catalog on the heap (including owned zig_version range) and free it before reading `Solution`.
    var res = blk: {
        const owned_name = try gpa.dupe(u8, "z_leaf");
        defer gpa.free(owned_name);
        const owned_zig_ver = try gpa.dupe(u8, ">=0.17.0-dev.1 <0.18.0");
        defer gpa.free(owned_zig_ver);

        // Order: `a` (lazy) decided first -> pushes `z_leaf`, then `b` (eager) promotes `a` BEFORE `z_leaf` is decided!
        const cands = [_]Candidate{
            .{
                .name = "a",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "a-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .zig_version = owned_zig_ver,
                .url = "https://ex/a.tar.gz",
                .deps = &.{.{ .name = owned_name, .range = "^1.0.0" }},
            },
            .{
                .name = "b",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "b-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                .url = "https://ex/b.tar.gz",
                .deps = &.{.{ .name = "a", .range = "^1.0.0", .lazy = false }},
            },
            .{
                .name = owned_name,
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .fingerprint = fp_pub,
                .zig_hash = "z_leaf-1.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                .url = "https://ex/leaf.tar.gz",
            },
            .{
                .name = owned_name,
                .registry = "corp",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .fingerprint = fp_corp,
                .zig_hash = "z_leaf-1.0.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                .url = "https://corp/leaf.tar.gz",
            },
        };
        break :blk try solve(gpa, .{ .candidates = &cands }, .{
            .target_zig_version = try semver.Version.parse("0.17.1"),
            .root_deps = &.{
                .{ .name = "a", .range = "^1.0.0", .lazy = true },
                .{ .name = "b", .range = "^1.0.0", .lazy = false },
                .{ .name = "z_leaf", .registry = "corp", .range = "^1.0.0", .fingerprint = fp_corp },
            },
        });
    };
    defer res.deinit(gpa);

    try std.testing.expect(res == .ok);
    try std.testing.expect(!res.ok.find("a").?.lazy);
    try std.testing.expect(!res.ok.findScoped("default", "z_leaf").?.lazy);
    try std.testing.expectEqualStrings(">=0.17.0-dev.1 <0.18.0", res.ok.find("a").?.candidate.zig_version.?);
    try std.testing.expectEqualStrings("https://corp/leaf.tar.gz", res.ok.findScoped("corp", "z_leaf").?.candidate.url);
}

test "solver explains missing override target and resolves incompatible diamond via override" {
    const gpa = std.testing.allocator;
    const catalog: Catalog = .{
        .candidates = &.{
            .{
                .name = "a",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "a-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .url = "https://ex/a.tar.gz",
                .deps = &.{.{ .name = "shared", .range = "^1.0.0" }},
            },
            .{
                .name = "b",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "b-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                .url = "https://ex/b.tar.gz",
                .deps = &.{.{ .name = "shared", .range = "^2.0.0" }},
            },
            .{
                .name = "shared",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "shared-1.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                .url = "https://ex/s1.tar.gz",
            },
            .{
                .name = "shared",
                .version = try semver.Version.parse("2.0.0"),
                .version_raw = "2.0.0",
                .zig_hash = "shared-2.0.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                .url = "https://ex/s2.tar.gz",
            },
        },
    };

    var missing_ov = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{.{ .name = "a", .range = "^1.0.0" }},
        .overrides = &.{.{ .name = "shared", .version = try semver.Version.parse("9.9.9") }},
    });
    defer missing_ov.deinit(gpa);
    try std.testing.expect(missing_ov == .conflict);
    try std.testing.expect(std.mem.find(u8, missing_ov.conflict.explanation, "override") != null);

    var override_res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "a", .range = "^1.0.0" },
            .{ .name = "b", .range = "^1.0.0" },
        },
        .overrides = &.{.{ .name = "shared", .version = try semver.Version.parse("2.0.0") }},
    });
    defer override_res.deinit(gpa);
    try std.testing.expect(override_res == .ok);
    try std.testing.expectEqualStrings("2.0.0", override_res.ok.find("shared").?.candidate.version_raw);
}

test "solver preserves corp -> default cross-registry deps and rolls back lazy promotion on backtrack" {
    const gpa = std.testing.allocator;
    const fp_shared = hash_mod.Fingerprint.fromInt(0x1111aaaa2222bbbb);
    const catalog: Catalog = .{
        .candidates = &.{
            .{
                .name = "svc",
                .registry = "corp",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "svc-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .url = "https://corp/svc.tar.gz",
                .deps = &.{
                    .{ .name = "pub_lib", .registry = "default", .range = "^1.0.0", .lazy = true },
                    .{ .name = "brancher", .registry = "corp", .range = ">=1.0.0 <3.0.0" },
                },
            },
            .{
                .name = "brancher",
                .registry = "corp",
                .version = try semver.Version.parse("2.0.0"),
                .version_raw = "2.0.0",
                .zig_hash = "brancher-2.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                .url = "https://corp/b2.tar.gz",
                .deps = &.{
                    .{ .name = "pub_lib", .registry = "default", .range = "^1.0.0", .lazy = false },
                    .{ .name = "missing_pkg", .registry = "corp", .range = "^1.0.0" },
                },
            },
            .{
                .name = "brancher",
                .registry = "corp",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "brancher-1.0.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                .url = "https://corp/b1.tar.gz",
                .deps = &.{},
            },
            .{
                .name = "pub_lib",
                .registry = "default",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .fingerprint = fp_shared,
                .zig_hash = "pub_lib-1.0.0-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                .url = "https://pub/lib.tar.gz",
            },
            .{
                .name = "other_pkg",
                .registry = "corp",
                .version = try semver.Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .fingerprint = fp_shared,
                .zig_hash = "other_pkg-1.0.0-EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
                .url = "https://corp/other.tar.gz",
            },
        },
    };

    var res = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{.{ .name = "svc", .registry = "corp", .range = "^1.0.0" }},
    });
    defer res.deinit(gpa);
    try std.testing.expect(res == .ok);
    const pub_resolved = res.ok.findScoped("default", "pub_lib").?;
    try std.testing.expectEqualStrings("1.0.0", pub_resolved.candidate.version_raw);
    try std.testing.expect(pub_resolved.lazy);

    var fp_conflict = try solve(gpa, catalog, .{
        .target_zig_version = try semver.Version.parse("0.17.1"),
        .root_deps = &.{
            .{ .name = "pub_lib", .registry = "default", .range = "^1.0.0" },
            .{ .name = "other_pkg", .registry = "corp", .range = "^1.0.0" },
        },
    });
    defer fp_conflict.deinit(gpa);
    try std.testing.expect(fp_conflict == .conflict);
    try std.testing.expect(std.mem.find(u8, fp_conflict.conflict.explanation, "fingerprint") != null);
}
