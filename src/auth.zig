//! Origin-scoped credentials and user-level auth configuration (`~/.config/rig/auth.zon`).
//!
//! Security invariant: Bearer tokens are only emitted for `https://` (or `git+https://`) URLs
//! matching an exact `(host, port)` rule (defaulting to port 443), and are never leaked over
//! plaintext `http://`, across origins, or to untrusted mirror proxies.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const manifest_mod = @import("manifest.zig");

pub const AuthConfig = union(enum) {
    none,
    bearer_token: []const u8,
};

pub const HostAuthRule = struct {
    host: []const u8,
    port: u16 = 443,
    source: Source,

    pub const Source = union(enum) {
        /// Literal token stored in user-local `auth.zon` (never commit to Git).
        token: []const u8,
        /// Environment variable name holding the Bearer token.
        env: []const u8,
    };
};

/// User-level host credential store parsed from `$RIG_AUTH_FILE` or `~/.config/rig/auth.zon`.
pub const AuthStore = struct {
    hosts: []const HostAuthRule = &.{},
    arena_state: ?std.heap.ArenaAllocator.State = null,

    pub const ParseError = error{
        InvalidSyntax,
        InvalidRoot,
        InvalidField,
        UnknownField,
        DuplicateField,
        OutOfMemory,
    };

    pub fn parse(gpa: Allocator, source: []const u8) ParseError!AuthStore {
        var pz = try zon.ParsedZon.parse(gpa, source);
        defer pz.deinit(gpa);

        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();
        const reader = pz.reader();

        var root_buf: [2]std.zig.Ast.Node.Index = undefined;
        const root_struct = pz.rootStruct(&root_buf);

        var hosts: std.ArrayList(HostAuthRule) = .empty;
        var seen_hosts_section = false;
        for (root_struct.ast.fields) |f| {
            const k = try reader.fieldName(arena, f);
            if (!std.mem.eql(u8, k, "hosts")) return error.UnknownField;
            if (seen_hosts_section) return error.DuplicateField;
            seen_hosts_section = true;

            var hb: [2]std.zig.Ast.Node.Index = undefined;
            const hs = reader.structFields(&hb, f) orelse return error.InvalidField;
            for (hs.ast.fields) |hf| {
                const raw_host = try reader.fieldName(arena, hf);
                const parsed_hp = try parseHostPortRule(arena, raw_host);

                for (hosts.items) |prev| {
                    if (prev.port == parsed_hp.port and std.ascii.eqlIgnoreCase(prev.host, parsed_hp.host)) {
                        return error.DuplicateField;
                    }
                }

                var rb: [2]std.zig.Ast.Node.Index = undefined;
                const rs = reader.structFields(&rb, hf) orelse return error.InvalidField;
                var tok: ?[]const u8 = null;
                var env_var: ?[]const u8 = null;
                for (rs.ast.fields) |rf| {
                    const rk = try reader.fieldName(arena, rf);
                    if (std.mem.eql(u8, rk, "token")) {
                        if (tok != null) return error.DuplicateField;
                        tok = try reader.string(arena, rf);
                    } else if (std.mem.eql(u8, rk, "env")) {
                        if (env_var != null) return error.DuplicateField;
                        env_var = try reader.string(arena, rf);
                    } else {
                        return error.UnknownField;
                    }
                }
                if ((tok != null) == (env_var != null)) return error.InvalidField;
                if (tok) |t| if (t.len == 0) return error.InvalidField;
                if (env_var) |ev| if (ev.len == 0) return error.InvalidField;

                try hosts.append(arena, .{
                    .host = parsed_hp.host,
                    .port = parsed_hp.port,
                    .source = if (tok) |t| .{ .token = t } else .{ .env = env_var.? },
                });
            }
        }

        return .{
            .hosts = try hosts.toOwnedSlice(arena),
            .arena_state = arena_inst.state,
        };
    }

    /// Loads user-level `auth.zon` if present; returns an empty store on `FileNotFound` and propagates parse/I/O errors.
    pub fn loadDefault(gpa: Allocator, io: Io, env: ?*const std.process.Environ.Map) !AuthStore {
        const env_map = env orelse return .{};
        const path = (try discoverAuthFilePath(gpa, env_map)) orelse return .{};
        defer gpa.free(path);

        const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(256 * 1024)) catch |err| switch (err) {
            error.FileNotFound => return .{},
            else => return err,
        };
        defer gpa.free(bytes);
        return parse(gpa, bytes);
    }

    pub fn deinit(self: *AuthStore, gpa: Allocator) void {
        if (self.arena_state) |s| s.promote(gpa).deinit();
        self.* = undefined;
    }

    /// Resolves Bearer authentication strictly for `https://` (or `git+https://`) URLs matching `(host, port)`.
    /// Explicit `auth.zon` host rule takes precedence and does not fall through to well-known forge env vars if unset.
    pub fn resolveForUrl(
        self: *const AuthStore,
        url: []const u8,
        env: ?*const std.process.Environ.Map,
    ) AuthConfig {
        const target = extractHttpsOrigin(url) orelse return .none;
        const clean_host = std.mem.trimEnd(u8, target.host, ".");

        for (self.hosts) |rule| {
            if (rule.port != target.port or !std.ascii.eqlIgnoreCase(rule.host, clean_host)) continue;
            switch (rule.source) {
                .token => |t| if (t.len > 0) return .{ .bearer_token = t },
                .env => |var_name| {
                    if (env) |e| {
                        if (e.get(var_name)) |val| if (val.len > 0) return .{ .bearer_token = val };
                    }
                },
            }
            return .none;
        }

        if (target.port != 443) return .none;
        const env_map = env orelse return .none;
        if (std.ascii.eqlIgnoreCase(clean_host, "github.com") or
            std.ascii.eqlIgnoreCase(clean_host, "api.github.com") or
            std.ascii.eqlIgnoreCase(clean_host, "codeload.github.com"))
        {
            if (env_map.get("GITHUB_TOKEN")) |t| if (t.len > 0) return .{ .bearer_token = t };
        } else if (std.ascii.eqlIgnoreCase(clean_host, "codeberg.org")) {
            if (env_map.get("CODEBERG_TOKEN")) |t| if (t.len > 0) return .{ .bearer_token = t };
        } else if (std.ascii.eqlIgnoreCase(clean_host, "gitlab.com")) {
            if (env_map.get("GITLAB_TOKEN")) |t| if (t.len > 0) return .{ .bearer_token = t };
        }
        return .none;
    }
};

/// Resolves authentication for a configured `rig.zon` registry:
/// explicit `.auth` -> `auth_store` host rule matching `reg.url` -> `.none`.
pub fn resolveRegistryAuth(
    reg: manifest_mod.Registry,
    env: ?*const std.process.Environ.Map,
    auth_store: ?*const AuthStore,
) AuthConfig {
    switch (reg.auth) {
        .none => {},
        .env => |var_name| {
            if (env) |e| {
                if (e.get(var_name)) |val| if (val.len > 0) return .{ .bearer_token = val };
            }
        },
        .env_token => {
            if (env) |e| {
                var upper_buf: [128]u8 = undefined;
                const prefix = "RIG_REGISTRY_";
                const suffix = "_TOKEN";
                if (prefix.len + reg.name.len + suffix.len <= upper_buf.len) {
                    @memcpy(upper_buf[0..prefix.len], prefix);
                    for (reg.name, 0..) |c, i| {
                        upper_buf[prefix.len + i] = if (std.ascii.isAlphanumeric(c)) std.ascii.toUpper(c) else '_';
                    }
                    @memcpy(upper_buf[prefix.len + reg.name.len ..][0..suffix.len], suffix);
                    const key = upper_buf[0 .. prefix.len + reg.name.len + suffix.len];
                    if (e.get(key)) |val| if (val.len > 0) return .{ .bearer_token = val };
                }
                if (e.get("RIG_REGISTRY_TOKEN")) |val| if (val.len > 0) return .{ .bearer_token = val };
            }
        },
    }
    if (auth_store) |store| return store.resolveForUrl(reg.url, env);
    return .none;
}

/// Discovers user-level auth file: `RIG_AUTH_FILE` -> `$XDG_CONFIG_HOME/rig/auth.zon` -> `$HOME/.config/rig/auth.zon`.
pub fn discoverAuthFilePath(gpa: Allocator, env: *const std.process.Environ.Map) Allocator.Error!?[]u8 {
    if (env.get("RIG_AUTH_FILE")) |p| {
        if (p.len > 0) return try gpa.dupe(u8, p);
    }
    if (env.get("XDG_CONFIG_HOME")) |xdg| {
        if (xdg.len > 0) return try std.fs.path.join(gpa, &.{ xdg, "rig", "auth.zon" });
    }
    if (builtin.target.os.tag == .windows) {
        if (env.get("APPDATA")) |appdata| {
            if (appdata.len > 0) return try std.fs.path.join(gpa, &.{ appdata, "rig", "auth.zon" });
        }
    } else {
        if (env.get("HOME")) |home| {
            if (home.len > 0) return try std.fs.path.join(gpa, &.{ home, ".config", "rig", "auth.zon" });
        }
    }
    return null;
}

/// Returns true iff `url_a` and `url_b` share the exact same `(scheme, host, effective_port)` origin.
pub fn sameOrigin(url_a: []const u8, url_b: []const u8) bool {
    const clean_a = if (std.mem.startsWith(u8, url_a, "git+")) url_a[4..] else url_a;
    const clean_b = if (std.mem.startsWith(u8, url_b, "git+")) url_b[4..] else url_b;
    const a = std.Uri.parse(clean_a) catch return false;
    const b = std.Uri.parse(clean_b) catch return false;
    if (!std.ascii.eqlIgnoreCase(a.scheme, b.scheme)) return false;

    const ha = hostRaw(a) orelse return false;
    const hb = hostRaw(b) orelse return false;
    if (!std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, ha, "."), std.mem.trimEnd(u8, hb, "."))) return false;

    const pa = a.port orelse defaultPort(a.scheme);
    const pb = b.port orelse defaultPort(b.scheme);
    return pa == pb;
}

fn extractHttpsOrigin(raw_url: []const u8) ?struct { host: []const u8, port: u16 } {
    const clean = if (std.mem.startsWith(u8, raw_url, "git+")) raw_url[4..] else raw_url;
    const uri = std.Uri.parse(clean) catch return null;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https")) return null;
    const host = hostRaw(uri) orelse return null;
    return .{ .host = host, .port = uri.port orelse 443 };
}

fn hostRaw(uri: std.Uri) ?[]const u8 {
    const hc = uri.host orelse return null;
    return switch (hc) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };
}

fn defaultPort(scheme: []const u8) ?u16 {
    if (std.ascii.eqlIgnoreCase(scheme, "https")) return 443;
    if (std.ascii.eqlIgnoreCase(scheme, "http")) return 80;
    if (std.ascii.eqlIgnoreCase(scheme, "ssh")) return 22;
    return null;
}

fn parseHostPortRule(arena: Allocator, raw: []const u8) AuthStore.ParseError!struct { host: []const u8, port: u16 } {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0 or trimmed[0] == '.') return error.InvalidField;

    var host_part = trimmed;
    var port: u16 = 443;
    if (trimmed[0] == '[') {
        const close = std.mem.findScalar(u8, trimmed, ']') orelse return error.InvalidField;
        host_part = trimmed[1..close];
        if (close + 1 < trimmed.len) {
            if (trimmed[close + 1] != ':') return error.InvalidField;
            port = std.fmt.parseInt(u16, trimmed[close + 2 ..], 10) catch return error.InvalidField;
            if (port == 0) return error.InvalidField;
        }
    } else if (std.mem.findScalarLast(u8, trimmed, ':')) |colon| {
        if (std.mem.findScalar(u8, trimmed[0..colon], ':') != null) return error.InvalidField;
        host_part = trimmed[0..colon];
        port = std.fmt.parseInt(u16, trimmed[colon + 1 ..], 10) catch return error.InvalidField;
        if (port == 0) return error.InvalidField;
    }

    const clean_host = std.mem.trimEnd(u8, host_part, ".");
    if (clean_host.len == 0 or clean_host[0] == '.') return error.InvalidField;
    const out = try arena.alloc(u8, clean_host.len);
    for (clean_host, 0..) |c, i| out[i] = std.ascii.toLower(c);
    return .{ .host = out, .port = port };
}

test "AuthStore enforces HTTPS origin and port scoping without leaking credentials" {
    const gpa = std.testing.allocator;
    var store = try AuthStore.parse(gpa,
        \\.{
        \\    .hosts = .{
        \\        .@"git.corp.internal" = .{ .token = "corp-secret" },
        \\        .@"git.corp.internal:8443" = .{ .token = "corp-8443-secret" },
        \\        .@"index.corp.internal" = .{ .env = "CORP_IDX_TOK" },
        \\    },
        \\}
    );
    defer store.deinit(gpa);

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("CORP_IDX_TOK", "idx-secret");
    try env.put("GITHUB_TOKEN", "gh-secret");

    try std.testing.expectEqualStrings("corp-secret", store.resolveForUrl("https://git.corp.internal/org/repo.git", &env).bearer_token);
    try std.testing.expectEqualStrings("corp-8443-secret", store.resolveForUrl("https://git.corp.internal:8443/org/repo.git", &env).bearer_token);
    try std.testing.expectEqualStrings("idx-secret", store.resolveForUrl("https://index.corp.internal/v1/a.zon", &env).bearer_token);
    try std.testing.expectEqualStrings("gh-secret", store.resolveForUrl("https://codeload.github.com/org/repo/tar.gz/v1", &env).bearer_token);
    try std.testing.expectEqualStrings("gh-secret", store.resolveForUrl("git+https://github.com/org/repo.git", &env).bearer_token);

    // Must never leak credentials over plaintext HTTP, unexpected ports, subdomains, or unrelated hosts.
    try std.testing.expect(store.resolveForUrl("http://git.corp.internal/org/repo.git", &env) == .none);
    try std.testing.expect(store.resolveForUrl("http://github.com/org/repo", &env) == .none);
    try std.testing.expect(store.resolveForUrl("https://git.corp.internal:9443/org/repo.git", &env) == .none);
    try std.testing.expect(store.resolveForUrl("https://evil.git.corp.internal/x", &env) == .none);
    try std.testing.expect(store.resolveForUrl("https://mirror.example.com/pkg.tar.gz", &env) == .none);

    try std.testing.expect(sameOrigin("https://github.com/a", "https://GITHUB.COM:443/b"));
    try std.testing.expect(sameOrigin("git+https://github.com/a", "https://github.com/b"));
    try std.testing.expect(!sameOrigin("https://github.com/a", "http://github.com/a"));
    try std.testing.expect(!sameOrigin("https://github.com/a", "https://mirror.example/a"));

    // Parser rejects duplicate hosts, leading wildcard dots, and empty tokens.
    try std.testing.expectError(error.DuplicateField, AuthStore.parse(gpa, ".{ .hosts = .{ .@\"a.ex\" = .{ .token = \"1\" }, .@\"A.EX\" = .{ .token = \"2\" } } }"));
    try std.testing.expectError(error.InvalidField, AuthStore.parse(gpa, ".{ .hosts = .{ .@\".github.com\" = .{ .token = \"1\" } } }"));
    try std.testing.expectError(error.InvalidField, AuthStore.parse(gpa, ".{ .hosts = .{ .@\"a.ex\" = .{ .token = \"\" } } }"));
}

test "resolveRegistryAuth follows scoped env var -> generic env var -> host store fallback" {
    const gpa = std.testing.allocator;
    var store = try AuthStore.parse(gpa, ".{ .hosts = .{ .@\"idx.store\" = .{ .token = \"store-tok\" } } }");
    defer store.deinit(gpa);

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("RIG_REGISTRY_CORP_TOKEN", "scoped-tok");
    try env.put("RIG_REGISTRY_TOKEN", "fallback-tok");

    const r1: manifest_mod.Registry = .{ .name = "corp", .url = "https://idx.corp/v1", .auth = .env_token };
    try std.testing.expectEqualStrings("scoped-tok", resolveRegistryAuth(r1, &env, &store).bearer_token);

    const r2: manifest_mod.Registry = .{ .name = "other", .url = "https://idx.other/v1", .auth = .env_token };
    try std.testing.expectEqualStrings("fallback-tok", resolveRegistryAuth(r2, &env, &store).bearer_token);

    const r3: manifest_mod.Registry = .{ .name = "hosted", .url = "https://idx.store/v1", .auth = .none };
    try std.testing.expectEqualStrings("store-tok", resolveRegistryAuth(r3, &env, &store).bearer_token);
}
