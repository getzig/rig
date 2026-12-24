//! HTTP/archive downloader, streaming file fetcher, and upstream tag prober powered by `dacheng-zig/kite`.
//!
//! Stacks `kite.CacheTransport -> kite.RetryTransport -> kite.Pool`.
//! Pure core modules (`zon`, `hash`, `graph`, `solver`) never import this file.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const build_options = @import("build_options");
const zio = @import("zio");
const kite = @import("kite");
const semver = @import("semver.zig");
const auth_mod = @import("auth.zig");

pub const AuthConfig = auth_mod.AuthConfig;

pub const FetchOptions = struct {
    /// Applied only to primary upstream URL (and same-origin fallbacks); never forwarded to proxies.
    auth: AuthConfig = .none,
    /// Optional origin-scoped user credential store for private hosts and cross-origin fallbacks.
    auth_store: ?*const auth_mod.AuthStore = null,
    /// Optional environment map for resolving `auth_store` env-backed rules.
    env: ?*const std.process.Environ.Map = null,
    /// Zero-trust mirror proxy base URLs tried before upstream (`<proxy>/<hash>.tar.gz`).
    proxies: []const []const u8 = &.{},
    /// Optional expected `zig_hash` used to construct mirror proxy URLs.
    expected_hash: ?[]const u8 = null,
    /// Optional fallback upstream URLs tried if primary upstream fails.
    fallback_urls: []const []const u8 = &.{},
    /// Appends `?upstream=<encoded>` to mirror proxy requests so cache-through proxies can fetch.
    forward_upstream_to_proxy: bool = true,
    /// Optional redirect policy hook (used by `rig-proxy` to re-validate every redirect hop against SSRF).
    check_redirect: ?kite.Client.CheckRedirect = null,
    /// Hard upper bound on downloaded bytes to protect against unbounded payloads.
    max_bytes: usize = 256 * 1024 * 1024,
};

pub const HttpError = error{
    HttpUnauthorized,
    HttpForbidden,
    HttpNotFound,
    HttpRateLimited,
    HttpServerError,
    HttpStatusNotOk,
    DownloadTooLarge,
};

pub const GitValidationError = error{
    InvalidGitUrl,
    InvalidGitRef,
};

pub const DownloadResult = struct {
    /// Final URL that served the bytes (proxy or upstream).
    served_from: []u8,
    bytes: []u8,

    pub fn deinit(self: *DownloadResult, gpa: Allocator) void {
        gpa.free(self.served_from);
        gpa.free(self.bytes);
        self.* = undefined;
    }
};

pub const ConditionalResult = union(enum) {
    not_modified,
    fetched: struct {
        bytes: []u8,
        etag: ?[]u8,
    },

    pub fn deinit(self: *ConditionalResult, gpa: Allocator) void {
        switch (self.*) {
            .not_modified => {},
            .fetched => |f| {
                gpa.free(f.bytes);
                if (f.etag) |e| gpa.free(e);
            },
        }
        self.* = undefined;
    }
};

pub const HostedRepo = struct {
    host: Host,
    owner: []const u8,
    repo: []const u8,
    current_tag: ?[]const u8,

    pub const Host = enum { github, codeberg, gitlab };

    pub fn archiveUrl(self: HostedRepo, gpa: Allocator, tag: []const u8) Allocator.Error![]u8 {
        const enc_tag = try percentEncodeAlloc(gpa, tag);
        defer gpa.free(enc_tag);
        return switch (self.host) {
            .github => gpa.print("https://github.com/{s}/{s}/archive/refs/tags/{s}.tar.gz", .{ self.owner, self.repo, enc_tag }),
            .codeberg => gpa.print("https://codeberg.org/{s}/{s}/archive/{s}.tar.gz", .{ self.owner, self.repo, enc_tag }),
            .gitlab => gpa.print("https://gitlab.com/{s}/{s}/-/archive/{s}/{s}-{s}.tar.gz", .{ self.owner, self.repo, enc_tag, self.repo, enc_tag }),
        };
    }

    pub fn tagsApiUrl(self: HostedRepo, gpa: Allocator, page: usize) Allocator.Error![]u8 {
        return switch (self.host) {
            .github => gpa.print("https://api.github.com/repos/{s}/{s}/tags?per_page=100&page={d}", .{ self.owner, self.repo, page }),
            .codeberg => gpa.print("https://codeberg.org/api/v1/repos/{s}/{s}/tags?limit=100&page={d}", .{ self.owner, self.repo, page }),
            .gitlab => blk: {
                const raw_proj = try gpa.print("{s}/{s}", .{ self.owner, self.repo });
                defer gpa.free(raw_proj);
                const proj = try percentEncodeAlloc(gpa, raw_proj);
                defer gpa.free(proj);
                break :blk gpa.print("https://gitlab.com/api/v4/projects/{s}/repository/tags?per_page=100&page={d}", .{ proj, page });
            },
        };
    }

    pub fn envTokenForHost(self: HostedRepo, env: *const std.process.Environ.Map) AuthConfig {
        const key: []const u8 = switch (self.host) {
            .github => "GITHUB_TOKEN",
            .codeberg => "CODEBERG_TOKEN",
            .gitlab => "GITLAB_TOKEN",
        };
        if (env.get(key)) |tok| {
            if (tok.len > 0) return .{ .bearer_token = tok };
        }
        return .none;
    }
};

pub const TagCandidate = struct {
    tag: []u8,
    version: semver.Version,

    pub fn deinit(self: *TagCandidate, gpa: Allocator) void {
        gpa.free(self.tag);
    }
};

fn tagCandidateLessThan(_: void, a: TagCandidate, b: TagCandidate) bool {
    return semver.compare(a.version, b.version) == .lt;
}

/// Validates a Git repository URL before invoking `git` CLI to prevent argument/helper injection.
/// Allows `https://`, `http://`, `ssh://`, `git://` (rejecting leading `-` hostnames) and strict SCP `user@host:path`.
pub fn validateGitRepoUrl(repo_url: []const u8) GitValidationError!void {
    if (repo_url.len == 0 or repo_url[0] == '-') return error.InvalidGitUrl;
    for (repo_url) |c| {
        if (c == 0 or c < 0x20 or c == 0x7f or std.ascii.isWhitespace(c)) return error.InvalidGitUrl;
    }

    const scheme_prefixes = [_][]const u8{ "https://", "http://", "ssh://", "git://" };
    for (scheme_prefixes) |prefix| {
        if (std.mem.startsWith(u8, repo_url, prefix)) {
            const rest = repo_url[prefix.len..];
            if (rest.len == 0) return error.InvalidGitUrl;
            const authority = std.mem.sliceTo(rest, '/');
            const host_part = if (std.mem.findScalarLast(u8, authority, '@')) |at| authority[at + 1 ..] else authority;
            if (host_part.len == 0 or host_part[0] == '-') return error.InvalidGitUrl;
            return;
        }
    }

    // Strict SCP-style SSH URL: `<user>@<host>:<path>` (rejects `ext::...`, missing `@`, leading `-` host, `::`).
    const colon = std.mem.findScalar(u8, repo_url, ':') orelse return error.InvalidGitUrl;
    if (colon == 0 or colon + 1 >= repo_url.len) return error.InvalidGitUrl;
    if (repo_url[colon + 1] == ':') return error.InvalidGitUrl;
    const before_colon = repo_url[0..colon];
    if (std.mem.findScalar(u8, before_colon, '/') != null) return error.InvalidGitUrl;
    const at = std.mem.findScalar(u8, before_colon, '@') orelse return error.InvalidGitUrl;
    const user = before_colon[0..at];
    const host = before_colon[at + 1 ..];
    if (user.len == 0 or user[0] == '-' or host.len == 0 or host[0] == '-') return error.InvalidGitUrl;
    return;
}

/// Validates a Git ref (`tag`/`rev`/`branch`) before passing to `git checkout` to prevent flag injection.
pub fn validateGitRef(ref: []const u8) GitValidationError!void {
    if (ref.len == 0 or ref[0] == '-') return error.InvalidGitRef;
    for (ref) |c| {
        if (c == 0 or c < 0x20 or c == 0x7f or std.ascii.isWhitespace(c)) return error.InvalidGitRef;
    }
}

/// HTTP client facade owning either a production `kite.Pool` stack or an injected test transport.
pub const Fetcher = struct {
    gpa: Allocator,
    client: kite.Client,
    stack: ?*OwnedStack = null,

    /// Heap-allocated so `cache -> retry -> pool` self-referential transport pointers remain stable across moves.
    const OwnedStack = struct {
        pool: kite.Pool,
        retry: kite.RetryTransport,
        cache: kite.CacheTransport,
    };

    pub fn init(gpa: Allocator, rt: *zio.Runtime, environ_map: ?*const std.process.Environ.Map) !Fetcher {
        const stack = try gpa.create(OwnedStack);
        errdefer gpa.destroy(stack);

        stack.pool = kite.Pool.init(gpa, rt.io(), .{
            .max_conns_per_origin = 8,
        });
        errdefer stack.pool.deinit();

        stack.retry = kite.RetryTransport.init(stack.pool.transport(), .{
            .max_retries = 3,
            .initial_backoff = .fromMilliseconds(150),
        });
        stack.cache = kite.CacheTransport.init(gpa, stack.retry.transport(), .{});
        errdefer stack.cache.deinit();

        var client = kite.Client.initWithTransportAndPool(
            gpa,
            rt.io(),
            stack.cache.transport(),
            &stack.pool,
            .{
                .user_agent = "rig/" ++ build_options.version,
                .default_max_body_bytes = 256 * 1024 * 1024,
            },
        );
        errdefer client.deinit();
        if (environ_map) |env| {
            try client.initDefaultProxies(env);
        }

        return .{ .gpa = gpa, .client = client, .stack = stack };
    }

    pub fn initWithTransport(gpa: Allocator, rt: *zio.Runtime, transport: kite.Transport) Fetcher {
        return .{
            .gpa = gpa,
            .client = kite.Client.initWithTransport(gpa, rt.io(), transport, .{
                .user_agent = "rig-test/" ++ build_options.version,
                .default_max_body_bytes = 64 * 1024 * 1024,
            }),
            .stack = null,
        };
    }

    pub fn deinit(self: *Fetcher) void {
        self.client.deinit();
        if (self.stack) |s| {
            s.cache.deinit();
            s.pool.deinit();
            self.gpa.destroy(s);
        }
        self.* = undefined;
    }

    /// Fetches a URL into memory with mirror proxy and fallback-URL failover.
    pub fn getBytes(self: *Fetcher, upstream_url: []const u8, opts: FetchOptions) !DownloadResult {
        if (opts.expected_hash) |h| {
            for (opts.proxies) |proxy_base| {
                const proxy_url = try buildProxyUrl(self.gpa, proxy_base, h, if (opts.forward_upstream_to_proxy) upstream_url else null);
                defer self.gpa.free(proxy_url);

                // Never forward upstream auth tokens to third-party mirror proxies.
                if (self.getSingleBytes(proxy_url, .none, opts.max_bytes, opts.check_redirect)) |bytes| {
                    errdefer self.gpa.free(bytes);
                    return .{
                        .served_from = try self.gpa.dupe(u8, proxy_url),
                        .bytes = bytes,
                    };
                } else |err| {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                }
            }
        }

        const primary_auth = resolveAuthForTarget(upstream_url, upstream_url, opts);
        if (self.getSingleBytes(upstream_url, primary_auth, opts.max_bytes, opts.check_redirect)) |bytes| {
            errdefer self.gpa.free(bytes);
            return .{
                .served_from = try self.gpa.dupe(u8, upstream_url),
                .bytes = bytes,
            };
        } else |first_err| {
            if (first_err == error.OutOfMemory or first_err == error.Canceled) return first_err;
            for (opts.fallback_urls) |fb| {
                if (std.mem.eql(u8, fb, upstream_url)) continue;
                const fb_auth = resolveAuthForTarget(fb, upstream_url, opts);
                if (self.getSingleBytes(fb, fb_auth, opts.max_bytes, opts.check_redirect)) |bytes| {
                    errdefer self.gpa.free(bytes);
                    return .{
                        .served_from = try self.gpa.dupe(u8, fb),
                        .bytes = bytes,
                    };
                } else |err| {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                }
            }
            return first_err;
        }
    }

    /// Streams a URL directly into `dest_dir/dest_rel` without buffering the full payload in RAM.
    /// Returns the URL that served the file (caller owns slice).
    pub fn downloadToFile(
        self: *Fetcher,
        io: Io,
        dest_dir: Io.Dir,
        dest_rel: []const u8,
        upstream_url: []const u8,
        opts: FetchOptions,
    ) ![]u8 {
        if (opts.expected_hash) |h| {
            for (opts.proxies) |proxy_base| {
                const proxy_url = try buildProxyUrl(self.gpa, proxy_base, h, if (opts.forward_upstream_to_proxy) upstream_url else null);
                defer self.gpa.free(proxy_url);

                if (self.streamSingleToFile(io, dest_dir, dest_rel, proxy_url, .none, opts.max_bytes, opts.check_redirect)) |_| {
                    return try self.gpa.dupe(u8, proxy_url);
                } else |err| {
                    dest_dir.deleteFile(io, dest_rel) catch {};
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                }
            }
        }

        const primary_auth = resolveAuthForTarget(upstream_url, upstream_url, opts);
        if (self.streamSingleToFile(io, dest_dir, dest_rel, upstream_url, primary_auth, opts.max_bytes, opts.check_redirect)) |_| {
            return try self.gpa.dupe(u8, upstream_url);
        } else |first_err| {
            dest_dir.deleteFile(io, dest_rel) catch {};
            if (first_err == error.OutOfMemory or first_err == error.Canceled) return first_err;
            for (opts.fallback_urls) |fb| {
                if (std.mem.eql(u8, fb, upstream_url)) continue;
                const fb_auth = resolveAuthForTarget(fb, upstream_url, opts);
                if (self.streamSingleToFile(io, dest_dir, dest_rel, fb, fb_auth, opts.max_bytes, opts.check_redirect)) |_| {
                    return try self.gpa.dupe(u8, fb);
                } else |err| {
                    dest_dir.deleteFile(io, dest_rel) catch {};
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                }
            }
            return first_err;
        }
    }

    /// Conditional GET with `If-None-Match` for disk-cached sparse index shards.
    pub fn getBytesConditional(
        self: *Fetcher,
        url: []const u8,
        auth: AuthConfig,
        if_none_match: ?[]const u8,
    ) !ConditionalResult {
        var hdrs = try self.buildRequestHeaders(auth, if_none_match);
        defer hdrs.deinit(self.gpa);

        var res = try self.client.fetch(.{
            .method = .GET,
            .url = url,
            .headers = hdrs.slice(),
        });
        defer res.deinit();

        const code = kite.statusCode(res.status);
        if (code == 304) return .not_modified;
        try checkHttpStatus(code);

        const bytes = try self.gpa.dupe(u8, res.body);
        errdefer self.gpa.free(bytes);
        const etag = if (res.headers.get("ETag")) |e| try self.gpa.dupe(u8, e) else null;
        return .{ .fetched = .{ .bytes = bytes, .etag = etag } };
    }

    /// Queries the upstream forge tags API (paginated up to 3 pages) and returns SemVer tags sorted ascending.
    pub fn probeTags(self: *Fetcher, repo: HostedRepo, auth: AuthConfig) ![]TagCandidate {
        var all: std.ArrayList(TagCandidate) = .empty;
        errdefer {
            for (all.items) |*t| t.deinit(self.gpa);
            all.deinit(self.gpa);
        }

        var page: usize = 1;
        while (page <= 3) : (page += 1) {
            const api_url = try repo.tagsApiUrl(self.gpa, page);
            defer self.gpa.free(api_url);

            const body = try self.getSingleBytes(api_url, auth, 16 * 1024 * 1024, null);
            defer self.gpa.free(body);

            const parsed_page = try parseForgeTagsJsonPage(self.gpa, body);
            defer self.gpa.free(parsed_page.tags);
            if (parsed_page.raw_count == 0) break;

            var moved: usize = 0;
            errdefer for (parsed_page.tags[moved..]) |*rem| rem.deinit(self.gpa);
            for (parsed_page.tags) |t| {
                try all.append(self.gpa, t);
                moved += 1;
            }
            if (parsed_page.raw_count < 100) break;
        }

        std.mem.sortUnstable(TagCandidate, all.items, {}, tagCandidateLessThan);
        return all.toOwnedSlice(self.gpa);
    }

    const RequestHeaders = struct {
        buf: [3]kite.Header = undefined,
        len: usize = 0,
        auth_val: ?[]u8 = null,

        fn slice(self: *const RequestHeaders) []const kite.Header {
            return self.buf[0..self.len];
        }

        fn deinit(self: *RequestHeaders, gpa: Allocator) void {
            if (self.auth_val) |v| gpa.free(v);
        }
    };

    fn buildRequestHeaders(self: *Fetcher, auth: AuthConfig, if_none_match: ?[]const u8) !RequestHeaders {
        var out: RequestHeaders = .{};
        out.buf[out.len] = .{ .name = "Accept", .value = "*/*" };
        out.len += 1;
        if (if_none_match) |etag| {
            out.buf[out.len] = .{ .name = "If-None-Match", .value = etag };
            out.len += 1;
        }
        switch (auth) {
            .none => {},
            .bearer_token => |tok| {
                out.auth_val = try kite.Client.bearerAuthValue(self.gpa, tok);
                out.buf[out.len] = .{ .name = "Authorization", .value = out.auth_val.? };
                out.len += 1;
            },
        }
        return out;
    }

    fn getSingleBytes(
        self: *Fetcher,
        url: []const u8,
        auth: AuthConfig,
        max_bytes: usize,
        check_redirect: ?kite.Client.CheckRedirect,
    ) ![]u8 {
        var hdrs = try self.buildRequestHeaders(auth, null);
        defer hdrs.deinit(self.gpa);

        var res = self.client.fetch(.{
            .method = .GET,
            .url = url,
            .headers = hdrs.slice(),
            .max_body_bytes = .{ .limited = max_bytes },
            .check_redirect = check_redirect,
        }) catch |err| switch (err) {
            error.BodyTooLarge => return error.DownloadTooLarge,
            else => return err,
        };
        defer res.deinit();

        try checkHttpStatus(kite.statusCode(res.status));
        if (res.body.len > max_bytes) return error.DownloadTooLarge;
        return self.gpa.dupe(u8, res.body);
    }

    fn streamSingleToFile(
        self: *Fetcher,
        io: Io,
        dest_dir: Io.Dir,
        dest_rel: []const u8,
        url: []const u8,
        auth: AuthConfig,
        max_bytes: usize,
        check_redirect: ?kite.Client.CheckRedirect,
    ) !void {
        var hdrs = try self.buildRequestHeaders(auth, null);
        defer hdrs.deinit(self.gpa);

        // Disable HTTP Content-Encoding auto-decompression so `.tar.gz` bytes remain verbatim for hashing.
        var pending = try self.client.open(.{
            .method = .GET,
            .url = url,
            .headers = hdrs.slice(),
            .auto_decompress = false,
            .check_redirect = check_redirect,
        });
        defer pending.deinit();

        var resp = try pending.receiveHead();
        defer resp.deinit();

        try checkHttpStatus(kite.statusCode(resp.status()));

        var file = try dest_dir.createFile(io, dest_rel, .{ .truncate = true });
        defer file.close(io);

        const buf = try self.gpa.alloc(u8, 32 * 1024);
        defer self.gpa.free(buf);

        var total: usize = 0;
        const r = resp.reader();
        while (true) {
            const n = r.readSliceShort(buf) catch |err| {
                if (resp.unwrapReadError()) |inner| return inner;
                return err;
            };
            if (n == 0) break;
            total += n;
            if (total > max_bytes) return error.DownloadTooLarge;
            try file.writeStreamingAll(io, buf[0..n]);
        }
    }
};

fn resolveAuthForTarget(target_url: []const u8, primary_url: []const u8, opts: FetchOptions) AuthConfig {
    if (opts.auth != .none and auth_mod.sameOrigin(target_url, primary_url)) {
        return opts.auth;
    }
    if (opts.auth_store) |store| {
        return store.resolveForUrl(target_url, opts.env);
    }
    return .none;
}

/// Probes SemVer tags from any generic Git remote via `git ls-remote --tags --refs`.
pub fn probeGitTags(gpa: Allocator, io: Io, raw_url: []const u8) ![]TagCandidate {
    const clean = if (std.mem.startsWith(u8, raw_url, "git+")) raw_url[4..] else raw_url;
    const repo_url = std.mem.sliceTo(clean, '#');
    try validateGitRepoUrl(repo_url);

    const res = try std.process.run(gpa, io, .{
        .argv = &.{ "git", "-c", "credential.interactive=never", "ls-remote", "--tags", "--refs", "--", repo_url },
        .stdout_limit = .limited(8 * 1024 * 1024),
    });
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    switch (res.term) {
        .exited => |c| if (c != 0) return error.GitProbeFailed,
        else => return error.GitProbeFailed,
    }

    var list: std.ArrayList(TagCandidate) = .empty;
    errdefer {
        for (list.items) |*t| t.deinit(gpa);
        list.deinit(gpa);
    }

    var lines = std.mem.splitScalar(u8, res.stdout, '\n');
    while (lines.next()) |line| {
        const ref_prefix = "refs/tags/";
        const idx = std.mem.find(u8, line, ref_prefix) orelse continue;
        const tag_slice = std.mem.trimEnd(u8, line[idx + ref_prefix.len ..], " \r\t");
        if (semver.parseTagVersion(tag_slice) == null) continue;
        const owned = try gpa.dupe(u8, tag_slice);
        errdefer gpa.free(owned);
        // Re-parse against `owned` so `Version.pre`/`build` slices live as long as `TagCandidate.tag`.
        try list.append(gpa, .{ .tag = owned, .version = semver.parseTagVersion(owned).? });
    }

    std.mem.sortUnstable(TagCandidate, list.items, {}, tagCandidateLessThan);
    return list.toOwnedSlice(gpa);
}

pub fn checkHttpStatus(code: u16) HttpError!void {
    if (code >= 200 and code < 300) return;
    return switch (code) {
        401 => error.HttpUnauthorized,
        403 => error.HttpForbidden,
        404 => error.HttpNotFound,
        429 => error.HttpRateLimited,
        500...599 => error.HttpServerError,
        else => error.HttpStatusNotOk,
    };
}

pub fn percentEncodeAlloc(gpa: Allocator, input: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const hex = "0123456789ABCDEF";
    for (input) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~') {
            try out.append(gpa, c);
        } else {
            try out.appendSlice(gpa, &.{ '%', hex[c >> 4], hex[c & 0x0f] });
        }
    }
    return out.toOwnedSlice(gpa);
}

fn buildProxyUrl(gpa: Allocator, proxy_base: []const u8, zig_hash: []const u8, upstream_opt: ?[]const u8) Allocator.Error![]u8 {
    const trimmed = std.mem.trimEnd(u8, proxy_base, "/");
    if (upstream_opt) |up| {
        const enc = try percentEncodeAlloc(gpa, up);
        defer gpa.free(enc);
        return gpa.print("{s}/{s}.tar.gz?upstream={s}", .{ trimmed, zig_hash, enc });
    }
    return gpa.print("{s}/{s}.tar.gz", .{ trimmed, zig_hash });
}

/// Recognizes GitHub / Codeberg / GitLab tarball or git URLs (including GitLab subgroups).
pub fn parseHostedRepo(url: []const u8) ?HostedRepo {
    const clean = if (std.mem.startsWith(u8, url, "git+")) url[4..] else url;
    const host_and_rest: struct { HostedRepo.Host, []const u8 } =
        if (std.ascii.startsWithIgnoreCase(clean, "https://github.com/"))
            .{ .github, clean["https://github.com/".len..] }
        else if (std.ascii.startsWithIgnoreCase(clean, "https://codeberg.org/"))
            .{ .codeberg, clean["https://codeberg.org/".len..] }
        else if (std.ascii.startsWithIgnoreCase(clean, "https://gitlab.com/"))
            .{ .gitlab, clean["https://gitlab.com/".len..] }
        else
            return null;

    const rest_no_query = std.mem.sliceTo(host_and_rest[1], '?');
    var current_tag: ?[]const u8 = null;
    if (std.mem.find(u8, rest_no_query, "/archive/refs/tags/")) |idx| {
        current_tag = stripArchiveExt(rest_no_query[idx + "/archive/refs/tags/".len ..]);
    } else if (std.mem.find(u8, rest_no_query, "/-/archive/")) |idx| {
        current_tag = std.mem.sliceTo(rest_no_query[idx + "/-/archive/".len ..], '/');
    } else if (std.mem.find(u8, rest_no_query, "/archive/")) |idx| {
        current_tag = stripArchiveExt(rest_no_query[idx + "/archive/".len ..]);
    } else if (std.mem.findScalar(u8, clean, '#')) |idx| {
        current_tag = clean[idx + 1 ..];
    }

    // For GitLab, allow nested subgroups before `/-/` or `/archive/` or the final repo segment.
    if (host_and_rest[0] == .gitlab) {
        const repo_path_raw = if (std.mem.find(u8, rest_no_query, "/-/")) |idx|
            rest_no_query[0..idx]
        else if (std.mem.find(u8, rest_no_query, "/archive/")) |idx|
            rest_no_query[0..idx]
        else
            std.mem.trimEnd(u8, std.mem.sliceTo(rest_no_query, '#'), "/");
        const last_slash = std.mem.findScalarLast(u8, repo_path_raw, '/') orelse return null;
        const owner = repo_path_raw[0..last_slash];
        const raw_repo = repo_path_raw[last_slash + 1 ..];
        if (owner.len == 0 or raw_repo.len == 0) return null;
        const repo = if (std.mem.endsWith(u8, raw_repo, ".git")) raw_repo[0 .. raw_repo.len - 4] else raw_repo;
        return .{ .host = .gitlab, .owner = owner, .repo = repo, .current_tag = current_tag };
    }

    var parts = std.mem.splitScalar(u8, rest_no_query, '/');
    const owner = parts.next() orelse return null;
    const raw_repo = parts.next() orelse return null;
    if (owner.len == 0 or raw_repo.len == 0) return null;

    const repo_no_frag = std.mem.sliceTo(raw_repo, '#');
    const repo = if (std.mem.endsWith(u8, repo_no_frag, ".git"))
        repo_no_frag[0 .. repo_no_frag.len - 4]
    else
        repo_no_frag;

    return .{
        .host = host_and_rest[0],
        .owner = owner,
        .repo = repo,
        .current_tag = current_tag,
    };
}

fn stripArchiveExt(name: []const u8) []const u8 {
    if (std.mem.endsWith(u8, name, ".tar.gz")) return name[0 .. name.len - 7];
    if (std.mem.endsWith(u8, name, ".tar.xz")) return name[0 .. name.len - 7];
    if (std.mem.endsWith(u8, name, ".tar.zst")) return name[0 .. name.len - 8];
    if (std.mem.endsWith(u8, name, ".tgz")) return name[0 .. name.len - 4];
    if (std.mem.endsWith(u8, name, ".zip")) return name[0 .. name.len - 4];
    return name;
}

const ParsedTagPage = struct {
    tags: []TagCandidate,
    raw_count: usize,
};

fn parseForgeTagsJsonPage(gpa: Allocator, json_bytes: []const u8) !ParsedTagPage {
    const Entry = struct {
        name: []const u8,
    };
    const parsed = try std.json.parseFromSlice([]Entry, gpa, json_bytes, .{
        .ignore_unknown_fields = true,
    });
    defer parsed.deinit();

    var list: std.ArrayList(TagCandidate) = .empty;
    errdefer {
        for (list.items) |*item| item.deinit(gpa);
        list.deinit(gpa);
    }

    for (parsed.value) |entry| {
        if (semver.parseTagVersion(entry.name) == null) continue;
        const tag_owned = try gpa.dupe(u8, entry.name);
        errdefer gpa.free(tag_owned);
        // Re-parse against `tag_owned` so `Version.pre`/`build` slices live as long as `TagCandidate.tag`.
        const owned_ver = semver.parseTagVersion(tag_owned).?;
        try list.append(gpa, .{ .tag = tag_owned, .version = owned_ver });
    }

    std.mem.sortUnstable(TagCandidate, list.items, {}, tagCandidateLessThan);
    return .{
        .tags = try list.toOwnedSlice(gpa),
        .raw_count = parsed.value.len,
    };
}

/// Parses GitHub/Codeberg/GitLab tags JSON (`[{"name":"v1.2.3"}, ...]`) into SemVer tags sorted ascending.
pub fn parseForgeTagsJson(gpa: Allocator, json_bytes: []const u8) ![]TagCandidate {
    const page = try parseForgeTagsJsonPage(gpa, json_bytes);
    return page.tags;
}

test "parseHostedRepo identifies GitHub, Codeberg, and GitLab subgroup URLs" {
    const gh = parseHostedRepo("https://github.com/lalinsky/zio/archive/refs/tags/v0.20.1.tar.gz").?;
    try std.testing.expectEqual(HostedRepo.Host.github, gh.host);
    try std.testing.expectEqualStrings("v0.20.1", gh.current_tag.?);

    const cb = parseHostedRepo("https://codeberg.org/ziglang/translate-c/archive/0.17.0.tar.gz").?;
    try std.testing.expectEqual(HostedRepo.Host.codeberg, cb.host);
    try std.testing.expectEqualStrings("0.17.0", cb.current_tag.?);

    const gl = parseHostedRepo("https://gitlab.com/org/sub/lib/-/archive/v1.4.0/lib-v1.4.0.tar.gz").?;
    try std.testing.expectEqual(HostedRepo.Host.gitlab, gl.host);
    try std.testing.expectEqualStrings("org/sub", gl.owner);
    try std.testing.expectEqualStrings("lib", gl.repo);
    try std.testing.expectEqualStrings("v1.4.0", gl.current_tag.?);

    try std.testing.expect(parseHostedRepo("https://internal.corp/pkg.tar.gz") == null);
}

test "validateGitRepoUrl and validateGitRef block argument and helper injection" {
    try validateGitRepoUrl("https://github.com/org/repo.git");
    try validateGitRepoUrl("git@github.com:org/repo.git");
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("file:///tmp/repo"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("--upload-pack=evil"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("https://ex/repo\n--flag"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("ext::sh -c evil"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("ext::/bin/sh"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("user@-oProxyCommand=evil:repo"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("ssh://-oProxyCommand=evil/repo"));
    try std.testing.expectError(error.InvalidGitUrl, validateGitRepoUrl("https://ex/repo\x01x"));

    try validateGitRef("v0.20.1");
    try std.testing.expectError(error.InvalidGitRef, validateGitRef("--orphan"));
    try std.testing.expectError(error.InvalidGitRef, validateGitRef(""));
}

test "Fetcher strips auth from proxy and cross-origin fallbacks, enforces max_bytes, and streams to disk" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();

    try mock.pushResponse(.{ .status = .not_found, .reason = "Not Found", .body = "miss" });
    try mock.pushResponse(.{ .status = .internal_server_error, .reason = "Err", .body = "err" });
    try mock.pushResponse(.{ .status = .ok, .reason = "OK", .body = "fallback-payload" });

    var fetcher = Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const served = try fetcher.downloadToFile(io, tmp.dir, "pkg.tar.gz", "https://upstream.example/pkg.tar.gz", .{
        .auth = .{ .bearer_token = "secret-token" },
        .proxies = &.{"https://proxy.example/p"},
        .fallback_urls = &.{"https://mirror.other.example/pkg.tar.gz"},
        .expected_hash = "demo-0.1.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    });
    defer gpa.free(served);

    try std.testing.expectEqualStrings("https://mirror.other.example/pkg.tar.gz", served);
    const reqs = mock.requests();
    try std.testing.expectEqual(@as(usize, 3), reqs.len);
    // Proxy and cross-origin fallback must NEVER receive upstream's Bearer token.
    try std.testing.expect(reqs[0].headers.get("Authorization") == null);
    try std.testing.expectEqualStrings("Bearer secret-token", reqs[1].headers.get("Authorization").?);
    try std.testing.expect(reqs[2].headers.get("Authorization") == null);

    // Enforces `max_bytes` on streaming downloads and cleans up partial file.
    try mock.pushResponse(.{ .status = .ok, .body = "0123456789ABCDEF" });
    try std.testing.expectError(
        error.DownloadTooLarge,
        fetcher.downloadToFile(io, tmp.dir, "too_big.bin", "https://upstream.example/big", .{ .max_bytes = 8 }),
    );
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "too_big.bin", .{}));
    try mock.expectDrained();
}

test "Fetcher classifies HTTP status codes and supports ETag 304 conditional GET" {
    const gpa = std.testing.allocator;
    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .unauthorized, .reason = "Unauthorized", .body = "" });
    try mock.pushResponse(.{ .status = .not_modified, .reason = "Not Modified", .body = "" });

    var fetcher = Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    try std.testing.expectError(error.HttpUnauthorized, fetcher.getBytes("https://ex/priv", .{}));

    var cond = try fetcher.getBytesConditional("https://ex/shard.zon", .none, "\"v1\"");
    defer cond.deinit(gpa);
    try std.testing.expect(cond == .not_modified);
    try std.testing.expectEqualStrings("\"v1\"", mock.requests()[1].headers.get("If-None-Match").?);
}

test "parseForgeTagsJson filters non-semver tags and sorts ascending" {
    const gpa = std.testing.allocator;
    const payload =
        \\[{"name":"v0.20.1"},{"name":"nightly"},{"name":"v0.19.0"},{"name":"0.20.0"}]
    ;
    const tags = try parseForgeTagsJson(gpa, payload);
    defer {
        for (tags) |*t| t.deinit(gpa);
        gpa.free(tags);
    }

    try std.testing.expectEqual(@as(usize, 3), tags.len);
    try std.testing.expectEqualStrings("v0.19.0", tags[0].tag);
    try std.testing.expectEqualStrings("0.20.0", tags[1].tag);
    try std.testing.expectEqualStrings("v0.20.1", tags[2].tag);
}
