//! Zero-trust immutable tarball mirror proxy (`rig-proxy`).
//!
//! Serves `GET`/`HEAD /p/<zig_hash>.tar.gz` with `Cache-Control: public, max-age=31536000, immutable`.
//! Security & scalability invariants:
//! 1. Upstream fetch is DISABLED by default unless `--allow-upstream-host` or `--allow-any-public-upstream` is set.
//! 2. URL hostnames, IPv4/IPv6 literals (including non-canonical/alternative forms), and every HTTP redirect hop
//!    are validated against SSRF rules (note: DNS-rebinding defense in multi-tenant nets still needs egress firewalling).
//! 3. Archives are streamed to/from disk, verified with safe tar extraction, and deduplicated via ref-counted singleflight.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zio = @import("zio");
const kite = @import("kite");
const fs_util = @import("fs_util.zig");
const archive = @import("archive.zig");
const hash_mod = @import("hash.zig");
const fetch_mod = @import("fetch.zig");

const max_request_headers = 128;
const max_request_line_bytes = 4096;

pub const UpstreamPolicy = union(enum) {
    /// Default safe mode: serve pre-cached artifacts only (never contact arbitrary upstream URLs).
    disabled,
    /// Allow HTTPS (port 443) upstream fetch only from explicit hostnames (exact host or subdomains) and never private IPs.
    allowlist: []const []const u8,
    /// Allow public HTTPS (port 443) hosts while blocking loopback, private, link-local, multicast, and metadata endpoints.
    any_public,
};

const InflightEntry = struct {
    mu: zio.Mutex = .init,
    refs: usize = 0,
};

pub const ProxyServer = struct {
    gpa: Allocator,
    io: Io,
    cache_dir: Io.Dir,
    fetcher: ?*fetch_mod.Fetcher = null,
    upstream_policy: UpstreamPolicy = .disabled,
    read_timeout: zio.Timeout = .fromSeconds(15),
    write_timeout: zio.Timeout = .fromSeconds(30),
    /// Ref-counted singleflight lock table keyed by `<zig_hash>` (evicted when refs reach 0).
    inflight_mu: zio.Mutex = .init,
    inflight: std.StringHashMapUnmanaged(*InflightEntry) = .empty,

    pub fn deinit(self: *ProxyServer) void {
        self.inflight_mu.lockUncancelable();
        var it = self.inflight.iterator();
        while (it.next()) |e| {
            self.gpa.free(e.key_ptr.*);
            self.gpa.destroy(e.value_ptr.*);
        }
        self.inflight.deinit(self.gpa);
        self.inflight_mu.unlock();
    }

    /// Handles a single HTTP/1.1 request with read/write timeouts and closes the connection.
    pub fn handleConnection(self: *ProxyServer, stream: zio.net.Stream) void {
        defer stream.close();

        var rbuf: [8192]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var r = stream.reader(&rbuf);
        r.timeout = self.read_timeout;
        var w = stream.writer(&wbuf);
        w.timeout = self.write_timeout;

        // Parse & copy method/target BEFORE draining headers, since subsequent reads may refill/rebase `rbuf`.
        const raw_req_line = r.interface.takeDelimiterInclusive('\n') catch return;
        const clean_line = std.mem.trimEnd(u8, raw_req_line, "\r\n");
        if (clean_line.len > max_request_line_bytes) {
            writeTextResponse(&w.interface, 414, "URI Too Long", "request line too long\n", false);
            w.interface.flush() catch {};
            return;
        }
        var parts = std.mem.splitScalar(u8, clean_line, ' ');
        const raw_method = parts.next() orelse return;
        const raw_target = parts.next() orelse return;

        var method_copy_buf: [16]u8 = undefined;
        if (raw_method.len == 0 or raw_method.len > method_copy_buf.len) {
            writeTextResponse(&w.interface, 405, "Method Not Allowed", "method not allowed\n", false);
            w.interface.flush() catch {};
            return;
        }
        @memcpy(method_copy_buf[0..raw_method.len], raw_method);
        const method = method_copy_buf[0..raw_method.len];

        var target_copy_buf: [max_request_line_bytes]u8 = undefined;
        if (raw_target.len == 0 or raw_target.len > target_copy_buf.len) {
            writeTextResponse(&w.interface, 414, "URI Too Long", "target too long\n", false);
            w.interface.flush() catch {};
            return;
        }
        @memcpy(target_copy_buf[0..raw_target.len], raw_target);
        const target = target_copy_buf[0..raw_target.len];

        var hdr_count: usize = 0;
        while (true) {
            const line = r.interface.takeDelimiterInclusive('\n') catch return;
            if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
            hdr_count += 1;
            if (hdr_count > max_request_headers) {
                writeTextResponse(&w.interface, 431, "Request Header Fields Too Large", "too many headers\n", false);
                w.interface.flush() catch {};
                return;
            }
        }

        const is_head = std.mem.eql(u8, method, "HEAD");
        if (!std.mem.eql(u8, method, "GET") and !is_head) {
            writeTextResponse(&w.interface, 405, "Method Not Allowed", "method not allowed\n", is_head);
            w.interface.flush() catch {};
            return;
        }

        if (std.mem.eql(u8, target, "/healthz")) {
            writeTextResponse(&w.interface, 200, "OK", "ok\n", is_head);
            w.interface.flush() catch {};
            return;
        }

        self.handlePackageRequest(&w.interface, target, is_head);
        w.interface.flush() catch {};
    }

    fn handlePackageRequest(self: *ProxyServer, out: *Io.Writer, target: []const u8, is_head: bool) void {
        const q_idx = std.mem.findScalar(u8, target, '?');
        const path = if (q_idx) |i| target[0..i] else target;
        const query = if (q_idx) |i| target[i + 1 ..] else "";

        if (!std.mem.startsWith(u8, path, "/p/") or !std.mem.endsWith(u8, path, ".tar.gz")) {
            writeTextResponse(out, 404, "Not Found", "not found\n", is_head);
            return;
        }

        const hash_str = path["/p/".len .. path.len - ".tar.gz".len];
        const expected = hash_mod.PackageHash.parse(hash_str) catch {
            writeTextResponse(out, 400, "Bad Request", "invalid zig package hash\n", is_head);
            return;
        };

        const cache_name = self.gpa.print("{s}.tar.gz", .{expected.slice()}) catch {
            writeTextResponse(out, 500, "Internal Server Error", "oom\n", is_head);
            return;
        };
        defer self.gpa.free(cache_name);

        if (self.streamCachedFile(out, cache_name, is_head)) return;

        // Cache miss: enforce upstream policy before parsing or contacting any external host.
        if (self.upstream_policy == .disabled or self.fetcher == null) {
            writeTextResponse(out, 404, "Not Found", "package not cached\n", is_head);
            return;
        }

        const raw_upstream = extractQueryParam(query, "upstream") orelse {
            writeTextResponse(out, 404, "Not Found", "package not cached\n", is_head);
            return;
        };
        const upstream_url = percentDecodeAlloc(self.gpa, raw_upstream) catch {
            writeTextResponse(out, 400, "Bad Request", "invalid upstream url\n", is_head);
            return;
        };
        defer self.gpa.free(upstream_url);

        validateUpstreamUrl(upstream_url, self.upstream_policy) catch |err| {
            const msg = switch (err) {
                error.UpstreamHostNotAllowed => "upstream host not in allowlist\n",
                error.SsrfBlocked => "upstream host blocked by SSRF policy\n",
                else => "invalid upstream url\n",
            };
            writeTextResponse(out, 403, "Forbidden", msg, is_head);
            return;
        };

        // Ref-counted singleflight per package hash: only fetch/verify/commit runs under `entry.mu`;
        // streaming the cached file happens AFTER releasing the lock so slow clients never block peers.
        const fetch_ok = blk: {
            const entry = self.acquireInflight(expected.slice()) catch {
                writeTextResponse(out, 500, "Internal Server Error", "oom\n", is_head);
                return;
            };
            // LIFO order is memory-safety critical: `entry.mu.unlock()` MUST run before `releaseInflight`
            // may destroy `entry` when `refs` drops to 0.
            defer self.releaseInflight(expected.slice());

            entry.mu.lockUncancelable();
            defer entry.mu.unlock();

            if (self.isCachedFile(cache_name)) break :blk true;

            const tok = fs_util.nextTempToken(self.io);
            const tmp_name = self.gpa.print(".tmp-{x}-{d}-{s}", .{ tok.nonce, tok.seq, cache_name }) catch {
                writeTextResponse(out, 500, "Internal Server Error", "oom\n", is_head);
                return;
            };
            defer {
                self.cache_dir.deleteFile(self.io, tmp_name) catch {};
                self.gpa.free(tmp_name);
            }

            const RedirectGuard = struct {
                fn check(ctx_ptr: ?*anyopaque, info: kite.Client.RedirectInfo) anyerror!kite.Client.RedirectDecision {
                    const srv: *const ProxyServer = @ptrCast(@alignCast(ctx_ptr.?));
                    try validateUpstreamUrl(info.to_url, srv.upstream_policy);
                    return .follow;
                }
            };

            const served = self.fetcher.?.downloadToFile(self.io, self.cache_dir, tmp_name, upstream_url, .{
                .forward_upstream_to_proxy = false,
                .check_redirect = .{ .ctx = self, .check = RedirectGuard.check },
            }) catch {
                writeTextResponse(out, 502, "Bad Gateway", "upstream fetch failed\n", is_head);
                return;
            };
            self.gpa.free(served);

            archive.verifyArchiveFile(self.gpa, self.io, self.cache_dir, tmp_name, expected) catch {
                writeTextResponse(out, 502, "Bad Gateway", "upstream hash verification failed\n", is_head);
                return;
            };

            Io.Dir.rename(self.cache_dir, tmp_name, self.cache_dir, cache_name, self.io) catch {
                writeTextResponse(out, 500, "Internal Server Error", "cache commit failed\n", is_head);
                return;
            };
            break :blk true;
        };

        if (fetch_ok and !self.streamCachedFile(out, cache_name, is_head)) {
            writeTextResponse(out, 500, "Internal Server Error", "cache read failed\n", is_head);
        }
    }

    fn isCachedFile(self: *ProxyServer, cache_name: []const u8) bool {
        var file = self.cache_dir.openFile(self.io, cache_name, .{}) catch return false;
        defer file.close(self.io);
        const st = file.stat(self.io) catch return false;
        return st.kind == .file;
    }

    fn acquireInflight(self: *ProxyServer, hash_slice: []const u8) Allocator.Error!*InflightEntry {
        self.inflight_mu.lockUncancelable();
        defer self.inflight_mu.unlock();
        if (self.inflight.get(hash_slice)) |entry| {
            entry.refs += 1;
            return entry;
        }

        const key = try self.gpa.dupe(u8, hash_slice);
        errdefer self.gpa.free(key);
        const entry = try self.gpa.create(InflightEntry);
        errdefer self.gpa.destroy(entry);
        entry.* = .{ .mu = .init, .refs = 1 };
        try self.inflight.put(self.gpa, key, entry);
        return entry;
    }

    fn releaseInflight(self: *ProxyServer, hash_slice: []const u8) void {
        self.inflight_mu.lockUncancelable();
        defer self.inflight_mu.unlock();
        const entry = self.inflight.get(hash_slice) orelse return;
        entry.refs -= 1;
        if (entry.refs == 0) {
            if (self.inflight.fetchRemove(hash_slice)) |kv| {
                self.gpa.free(kv.key);
                self.gpa.destroy(kv.value);
            }
        }
    }

    fn streamCachedFile(self: *ProxyServer, out: *Io.Writer, cache_name: []const u8, is_head: bool) bool {
        var file = self.cache_dir.openFile(self.io, cache_name, .{}) catch return false;
        defer file.close(self.io);

        const st = file.stat(self.io) catch return false;
        if (st.kind != .file) return false;

        // Allocate streaming buffer before emitting 200 OK headers so OOM never truncates a committed response.
        const buf: ?[]u8 = if (is_head) null else self.gpa.alloc(u8, 32 * 1024) catch return false;
        defer if (buf) |b| self.gpa.free(b);

        out.print(
            "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nCache-Control: public, max-age=31536000, immutable\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{st.size},
        ) catch return true;
        if (is_head) return true;

        var pos: u64 = 0;
        while (pos < st.size) {
            const n = file.readPositional(self.io, &.{buf.?}, pos) catch break;
            if (n == 0) break;
            out.writeAll(buf.?[0..n]) catch break;
            pos += n;
        }
        return true;
    }
};

pub const UpstreamValidationError = error{
    InvalidUrl,
    UnsupportedScheme,
    UpstreamHostNotAllowed,
    SsrfBlocked,
};

/// Validates an upstream URL against the configured policy and blocks SSRF targets.
pub fn validateUpstreamUrl(raw_url: []const u8, policy: UpstreamPolicy) UpstreamValidationError!void {
    const uri = std.Uri.parse(raw_url) catch return error.InvalidUrl;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https")) return error.UnsupportedScheme;
    if (uri.user != null or uri.password != null) return error.InvalidUrl;
    if (uri.port) |p| {
        if (p != 443) return error.SsrfBlocked;
    }

    const host_comp = uri.host orelse return error.InvalidUrl;
    var decoded_buf: [512]u8 = undefined;
    const raw_host = switch (host_comp) {
        .raw => |s| s,
        .percent_encoded => |s| percentDecodeBuf(&decoded_buf, s) catch return error.InvalidUrl,
    };
    const host = std.mem.trimEnd(u8, raw_host, ".");
    if (host.len == 0) return error.InvalidUrl;

    if (isForbiddenHostOrIp(host)) return error.SsrfBlocked;

    switch (policy) {
        .disabled => return error.UpstreamHostNotAllowed,
        .any_public => return,
        .allowlist => |allowed| {
            for (allowed) |pat| {
                if (hostMatchesAllowlist(host, pat)) return;
            }
            return error.UpstreamHostNotAllowed;
        },
    }
}

fn hostMatchesAllowlist(host: []const u8, pattern: []const u8) bool {
    const clean_pat = std.mem.trim(u8, pattern, " \t.");
    if (clean_pat.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(host, clean_pat)) return true;
    if (host.len > clean_pat.len and host[host.len - clean_pat.len - 1] == '.') {
        return std.ascii.eqlIgnoreCase(host[host.len - clean_pat.len ..], clean_pat);
    }
    return false;
}

fn isForbiddenHostOrIp(raw_host: []const u8) bool {
    const host = if (raw_host.len >= 2 and raw_host[0] == '[' and raw_host[raw_host.len - 1] == ']')
        raw_host[1 .. raw_host.len - 1]
    else
        raw_host;
    if (host.len == 0) return true;

    if (std.ascii.eqlIgnoreCase(host, "localhost") or
        std.ascii.endsWithIgnoreCase(host, ".localhost") or
        std.ascii.endsWithIgnoreCase(host, ".local") or
        std.ascii.endsWithIgnoreCase(host, ".internal"))
    {
        return true;
    }

    if (parseIpv4Octets(host)) |ip| {
        return isForbiddenIpv4(ip);
    }

    // Parse full 128-bit IPv6 (catches non-canonical forms like `0:0:0:0:0:0:0:1`, `::ffff:127.0.0.1`, `ff02::1`).
    if (std.mem.findScalar(u8, host, ':') != null) {
        const ip6 = std.Io.net.Ip6Address.parse(host, 0) catch return true; // Fail-closed on malformed IPv6.
        return isForbiddenIpv6(ip6.bytes);
    }

    // Reject alternative numeric IPv4 encodings (`0x7f000001`, `2130706433`, `127.1`, `0177.0.0.1`).
    if (looksLikeNumericHost(host)) return true;

    return false;
}

fn isForbiddenIpv4(ip: [4]u8) bool {
    if (ip[0] == 0 or ip[0] == 10 or ip[0] == 127) return true; // 0/8, 10/8, 127/8
    if (ip[0] == 100 and (ip[1] & 0xc0) == 64) return true; // 100.64.0.0/10 CGNAT
    if (ip[0] == 169 and ip[1] == 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (ip[0] == 172 and ip[1] >= 16 and ip[1] <= 31) return true; // 172.16.0.0/12
    if (ip[0] == 192 and ip[1] == 0 and ip[2] == 0) return true; // 192.0.0.0/24 IETF protocol assignments
    if (ip[0] == 192 and ip[1] == 0 and ip[2] == 2) return true; // 192.0.2.0/24 TEST-NET-1
    if (ip[0] == 192 and ip[1] == 168) return true; // 192.168.0.0/16
    if (ip[0] == 198 and (ip[1] == 18 or ip[1] == 19)) return true; // 198.18.0.0/15 benchmarking
    if (ip[0] == 198 and ip[1] == 51 and ip[2] == 100) return true; // 198.51.100.0/24 TEST-NET-2
    if (ip[0] == 203 and ip[1] == 0 and ip[2] == 113) return true; // 203.0.113.0/24 TEST-NET-3
    if (ip[0] >= 224) return true; // multicast & reserved
    return false;
}

fn isForbiddenIpv6(b: [16]u8) bool {
    // Unspecified `::`, loopback `::1`, and deprecated IPv4-compatible `::/96` (e.g. `::127.0.0.1`).
    if (std.mem.allEqual(u8, b[0..12], 0)) {
        if (b[12] == 0 and b[13] == 0 and b[14] == 0 and (b[15] == 0 or b[15] == 1)) return true;
        return isForbiddenIpv4(b[12..16].*);
    }
    // ULA `fc00::/7`, link-local `fe80::/10`, deprecated site-local `fec0::/10`, multicast `ff00::/8`.
    if ((b[0] & 0xfe) == 0xfc) return true;
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true;
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0xc0) return true;
    if (b[0] == 0xff) return true;
    // 6to4 `2002::/16` (embeds IPv4 in bytes 2..6).
    if (b[0] == 0x20 and b[1] == 0x02) return isForbiddenIpv4(b[2..6].*);
    // NAT64 well-known prefix `64:ff9b::/96` (embeds IPv4 in last 4 bytes).
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and
        std.mem.allEqual(u8, b[4..12], 0))
    {
        return isForbiddenIpv4(b[12..16].*);
    }
    // IPv4-mapped `::ffff:0:0/96`.
    if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) {
        return isForbiddenIpv4(b[12..16].*);
    }
    return false;
}

/// Returns true if every dot-separated label looks like a decimal, hex (`0x..`), or octal integer.
fn looksLikeNumericHost(host: []const u8) bool {
    var it = std.mem.splitScalar(u8, host, '.');
    var saw_any = false;
    while (it.next()) |seg| {
        if (seg.len == 0) return true;
        saw_any = true;
        if (std.ascii.startsWithIgnoreCase(seg, "0x")) {
            if (seg.len == 2) return false;
            for (seg[2..]) |c| if (!std.ascii.isHex(c)) return false;
        } else {
            for (seg) |c| if (!std.ascii.isDigit(c)) return false;
        }
    }
    return saw_any;
}

fn parseIpv4Octets(host: []const u8) ?[4]u8 {
    var it = std.mem.splitScalar(u8, host, '.');
    var out: [4]u8 = undefined;
    var i: usize = 0;
    while (it.next()) |seg| : (i += 1) {
        if (i >= 4 or seg.len == 0) return null;
        if (seg.len > 1 and seg[0] == '0') return null; // Reject octal ambiguity (caught by `looksLikeNumericHost`).
        out[i] = std.fmt.parseInt(u8, seg, 10) catch return null;
    }
    return if (i == 4) out else null;
}

fn writeTextResponse(out: *Io.Writer, status: u16, reason: []const u8, body: []const u8, is_head: bool) void {
    out.print(
        "HTTP/1.1 {d} {s}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, reason, body.len },
    ) catch return;
    if (!is_head) out.writeAll(body) catch {};
}

fn extractQueryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return null;
}

fn percentDecodeBuf(buf: []u8, input: []const u8) ![]const u8 {
    var out_len: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        if (out_len >= buf.len) return error.InvalidPercentEncoding;
        if (input[i] == '%') {
            if (i + 2 >= input.len) return error.InvalidPercentEncoding;
            const hi = std.fmt.charToDigit(input[i + 1], 16) catch return error.InvalidPercentEncoding;
            const lo = std.fmt.charToDigit(input[i + 2], 16) catch return error.InvalidPercentEncoding;
            buf[out_len] = (hi << 4) | lo;
            out_len += 1;
            i += 3;
        } else {
            buf[out_len] = input[i];
            out_len += 1;
            i += 1;
        }
    }
    return buf[0..out_len];
}

fn percentDecodeAlloc(gpa: Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%') {
            if (i + 2 >= input.len) return error.InvalidPercentEncoding;
            const hi = std.fmt.charToDigit(input[i + 1], 16) catch return error.InvalidPercentEncoding;
            const lo = std.fmt.charToDigit(input[i + 2], 16) catch return error.InvalidPercentEncoding;
            try out.append(gpa, (hi << 4) | lo);
            i += 3;
        } else {
            try out.append(gpa, input[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(gpa);
}

test "validateUpstreamUrl blocks SSRF bypass variants (trailing dot, non-canonical IPv6, numeric IPv4) and enforces allowlist" {
    try std.testing.expectError(error.UpstreamHostNotAllowed, validateUpstreamUrl("https://github.com/a/b.tar.gz", .disabled));
    try std.testing.expectError(error.UnsupportedScheme, validateUpstreamUrl("http://github.com/a/b.tar.gz", .any_public));

    // Standard + bypass SSRF payloads:
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://127.0.0.1/secret", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://localhost./secret", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://169.254.169.254/latest/meta-data", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://10.0.0.1/internal", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://172.16.0.1/internal", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://192.168.1.1/internal", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://100.64.0.1/cgnat", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://0x7f000001/hex", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://2130706433/dec", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://127.1/short", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://0177.0.0.1/oct", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[::1]/local", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[0:0:0:0:0:0:0:1]/noncanon", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[0:0:0:0:0:ffff:127.0.0.1]/v4mapped", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[ff02::1]/multicast", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[64:ff9b::169.254.169.254]/nat64", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[::127.0.0.1]/v4compat", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://[2002:7f00:0001::1]/6to4", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://198.18.0.1/bench", .any_public));
    try std.testing.expectError(error.SsrfBlocked, validateUpstreamUrl("https://github.com:6379/redis", .any_public));
    try std.testing.expectError(error.InvalidUrl, validateUpstreamUrl("https://user@github.com/a.tar.gz", .any_public));

    const allow = [_][]const u8{"github.com"};
    try validateUpstreamUrl("https://github.com/lalinsky/zio/archive/v0.20.1.tar.gz", .{ .allowlist = &allow });
    try validateUpstreamUrl("https://codeload.github.com/a/b.tar.gz", .{ .allowlist = &allow });
    try std.testing.expectError(error.UnsupportedScheme, validateUpstreamUrl("http://github.com/a/b.tar.gz", .{ .allowlist = &allow }));
    try std.testing.expectError(error.UpstreamHostNotAllowed, validateUpstreamUrl("https://evil.example/a.tar.gz", .{ .allowlist = &allow }));
}

test "ProxyServer handles large headers without req_line corruption, evicts inflight locks, blocks SSRF redirects, and caches verified tarballs" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "src/mini");
    const fp: hash_mod.Fingerprint = .{ .id = 0x11223344, .checksum = std.hash.Crc32.hash("mini") };
    const zon_s = try gpa.print(".{{ .name = .mini, .version = \"0.1.0\", .fingerprint = 0x{x}, .paths = .{{ \"build.zig.zon\" }} }}\n", .{fp.int()});
    defer gpa.free(zon_s);
    try tmp.dir.writeFile(io, .{ .sub_path = "src/mini/build.zig.zon", .data = zon_s });

    var pkg_dir = try tmp.dir.openDir(io, "src/mini", .{ .iterate = true });
    defer pkg_dir.close(io);
    const real_hash = try hash_mod.computePackageHash(gpa, io, pkg_dir, "mini", "0.1.0", fp.id, .{ .include_paths = &.{"build.zig.zon"} });

    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const tgz_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "mini.tar.gz" });
    defer gpa.free(tgz_abs);
    const src_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "src" });
    defer gpa.free(src_abs);
    const tar_res = std.process.run(gpa, io, .{
        .argv = &.{ "env", "COPYFILE_DISABLE=1", "tar", "-czf", tgz_abs, "-C", src_abs, "mini" },
    }) catch return error.SkipZigTest;
    defer gpa.free(tar_res.stdout);
    defer gpa.free(tar_res.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, tar_res.term);
    const valid_tgz = try tmp.dir.readFileAlloc(io, "mini.tar.gz", gpa, .limited(1024 * 1024));
    defer gpa.free(valid_tgz);

    try tmp.dir.createDirPath(io, "cache");
    var cache_dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer cache_dir.close(io);

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .ok, .body = valid_tgz });
    try mock.pushResponse(.{ .status = .ok, .body = "corrupted-payload" });
    // Redirect from allowlisted host to AWS metadata IP must be rejected by CheckRedirect.
    try mock.pushResponse(.{
        .status = .found,
        .headers = &.{.{ .name = "Location", .value = "https://169.254.169.254/latest/meta-data" }},
        .body = "",
    });

    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    const addr = try zio.net.IpAddress.parseIp4("127.0.0.1", 0);
    const srv = try addr.listen(.{});
    defer srv.close();

    const allow_hosts = [_][]const u8{"upstream.example"};
    var proxy_srv: ProxyServer = .{
        .gpa = gpa,
        .io = io,
        .cache_dir = cache_dir,
        .fetcher = &fetcher,
        .upstream_policy = .{ .allowlist = &allow_hosts },
    };
    defer proxy_srv.deinit();

    const Worker = struct {
        fn accept(s: zio.net.Server, p: *ProxyServer, grp: *zio.Group) void {
            while (true) {
                const stream = s.accept(.{}) catch return;
                grp.spawn(handleOne, .{ p, stream }) catch {
                    stream.close();
                    return;
                };
            }
        }
        fn handleOne(p: *ProxyServer, stream: zio.net.Stream) void {
            p.handleConnection(stream);
        }
    };

    var conn_group: zio.Group = .init;
    defer conn_group.cancel();
    var accept_group: zio.Group = .init;
    defer accept_group.cancel();
    try accept_group.spawn(Worker.accept, .{ srv, &proxy_srv, &conn_group });

    var client = kite.Client.init(gpa, rt.io(), .{});
    defer client.deinit();
    const port = srv.socket.address.ip.getPort();

    // 1. SSRF attempt blocked with 403.
    const ssrf_url = try gpa.print("http://127.0.0.1:{d}/p/{s}.tar.gz?upstream=https%3A%2F%2F169.254.169.254%2Fmeta", .{ port, real_hash.slice() });
    defer gpa.free(ssrf_url);
    var r1 = try client.get(ssrf_url);
    defer r1.deinit();
    try std.testing.expectEqual(@as(u16, 403), kite.statusCode(r1.status));

    // 2. Large headers (>8 KiB) forcing rbuf refill must NOT corrupt req_line.
    const health_url = try gpa.print("http://127.0.0.1:{d}/healthz", .{port});
    defer gpa.free(health_url);
    const pad_val = try gpa.alloc(u8, 4500);
    defer gpa.free(pad_val);
    @memset(pad_val, 'X');
    var r2 = try client.fetch(.{
        .method = .GET,
        .url = health_url,
        .headers = &.{
            .{ .name = "X-Pad-1", .value = pad_val },
            .{ .name = "X-Pad-2", .value = pad_val },
        },
    });
    defer r2.deinit();
    try std.testing.expectEqual(@as(u16, 200), kite.statusCode(r2.status));

    // 3. Two concurrent clients miss on the same hash -> singleflight fetches upstream ONLY ONCE.
    const miss_ok_url = try gpa.print("http://127.0.0.1:{d}/p/{s}.tar.gz?upstream=https%3A%2F%2Fupstream.example%2Fmini.tar.gz", .{ port, real_hash.slice() });
    defer gpa.free(miss_ok_url);
    const ClientFetch = struct {
        fn run(g: Allocator, io_rt: Io, url: []const u8, status_out: *u16, body_out: *?[]u8) void {
            var c = kite.Client.init(g, io_rt, .{});
            defer c.deinit();
            var resp = c.get(url) catch return;
            defer resp.deinit();
            status_out.* = kite.statusCode(resp.status);
            body_out.* = g.dupe(u8, resp.body) catch null;
        }
    };
    var st_a: u16 = 0;
    var st_b: u16 = 0;
    var body_a: ?[]u8 = null;
    var body_b: ?[]u8 = null;
    defer if (body_a) |b| gpa.free(b);
    defer if (body_b) |b| gpa.free(b);
    var client_grp: zio.Group = .init;
    try client_grp.spawn(ClientFetch.run, .{ gpa, rt.io(), miss_ok_url, &st_a, &body_a });
    try client_grp.spawn(ClientFetch.run, .{ gpa, rt.io(), miss_ok_url, &st_b, &body_b });
    try client_grp.wait();
    try std.testing.expectEqual(@as(u16, 200), st_a);
    try std.testing.expectEqual(@as(u16, 200), st_b);
    try std.testing.expectEqualStrings(valid_tgz, body_a.?);
    try std.testing.expectEqualStrings(valid_tgz, body_b.?);

    // 4. HEAD on now-cached hash returns 200 with empty body.
    const hit_url = try gpa.print("http://127.0.0.1:{d}/p/{s}.tar.gz", .{ port, real_hash.slice() });
    defer gpa.free(hit_url);
    var r4 = try client.fetch(.{ .method = .HEAD, .url = hit_url });
    defer r4.deinit();
    try std.testing.expectEqual(@as(u16, 200), kite.statusCode(r4.status));
    try std.testing.expectEqual(@as(usize, 0), r4.body.len);

    // 5. Tampered upstream payload fails hash check with 502.
    const bad_up_url = try gpa.print("http://127.0.0.1:{d}/p/miss-0.1.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB.tar.gz?upstream=https%3A%2F%2Fupstream.example%2Fbad.tar.gz", .{port});
    defer gpa.free(bad_up_url);
    var r5 = try client.get(bad_up_url);
    defer r5.deinit();
    try std.testing.expectEqual(@as(u16, 502), kite.statusCode(r5.status));

    // 6. SSRF redirect to metadata IP fails with 502 (blocked by CheckRedirect).
    const redir_url = try gpa.print("http://127.0.0.1:{d}/p/redir-0.1.0-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC.tar.gz?upstream=https%3A%2F%2Fupstream.example%2Fredir.tar.gz", .{port});
    defer gpa.free(redir_url);
    var r6 = try client.get(redir_url);
    defer r6.deinit();
    try std.testing.expectEqual(@as(u16, 502), kite.statusCode(r6.status));

    try mock.expectDrained();
    accept_group.cancel();
    conn_group.wait() catch {};

    // Ref-counted inflight map must be completely empty after all requests complete (no memory leak).
    try std.testing.expectEqual(@as(usize, 0), proxy_srv.inflight.count());
}
