//! `rig-proxy` executable — self-hostable zero-trust immutable tarball mirror proxy.
//!
//! Default mode is cache-only (no arbitrary upstream fetching) to prevent SSRF.
//! Pass `--allow-upstream-host <h1,h2>` (recommended) or `--allow-any-public-upstream` to enable cache-through.

const std = @import("std");
const zio = @import("zio");
const rig = @import("rig");

pub const std_options_debug_io = zio.debug_io;

pub const CliConfig = struct {
    show_help: bool = false,
    host: []const u8 = "127.0.0.1",
    port: u16 = 8080,
    cache_path: []const u8 = ".rig-proxy-cache",
    max_conns: usize = 64,
    allow_any_public: bool = false,
    allow_hosts: [][]const u8 = &.{},

    pub fn deinit(self: *CliConfig, gpa: std.mem.Allocator) void {
        gpa.free(self.allow_hosts);
        self.* = undefined;
    }

    pub fn upstreamPolicy(self: *const CliConfig) rig.proxy.UpstreamPolicy {
        if (self.allow_hosts.len > 0) return .{ .allowlist = self.allow_hosts };
        if (self.allow_any_public) return .any_public;
        return .disabled;
    }
};

pub const ArgError = error{
    MissingArgument,
    InvalidListenAddress,
    InvalidArgument,
    ConflictingUpstreamPolicy,
    OutOfMemory,
};

pub fn parseArgs(gpa: std.mem.Allocator, args: []const []const u8) ArgError!CliConfig {
    var cfg: CliConfig = .{};
    var allow_hosts: std.ArrayList([]const u8) = .empty;
    errdefer allow_hosts.deinit(gpa);

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--help") or std.mem.eql(u8, args[i], "-h")) {
            cfg.show_help = true;
            allow_hosts.deinit(gpa);
            return cfg;
        } else if (std.mem.eql(u8, args[i], "--listen")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            const raw = args[i];
            const colon = std.mem.findScalarLast(u8, raw, ':') orelse return error.InvalidListenAddress;
            const raw_host = raw[0..colon];
            if (raw_host.len == 0) return error.InvalidListenAddress;
            if (raw_host.len >= 2 and raw_host[0] == '[' and raw_host[raw_host.len - 1] == ']') {
                cfg.host = raw_host[1 .. raw_host.len - 1];
                if (cfg.host.len == 0) return error.InvalidListenAddress;
            } else {
                // Bare IPv6 literals without brackets (e.g. `::1:8080`) are ambiguous and rejected.
                if (std.mem.findScalar(u8, raw_host, ':') != null) return error.InvalidListenAddress;
                cfg.host = raw_host;
            }
            cfg.port = std.fmt.parseInt(u16, raw[colon + 1 ..], 10) catch return error.InvalidListenAddress;
        } else if (std.mem.eql(u8, args[i], "--cache-dir")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            cfg.cache_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--allow-upstream-host")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            var it = std.mem.splitScalar(u8, args[i], ',');
            while (it.next()) |h| {
                const t = std.mem.trim(u8, h, " \t");
                if (t.len > 0) try allow_hosts.append(gpa, t);
            }
        } else if (std.mem.eql(u8, args[i], "--allow-any-public-upstream")) {
            cfg.allow_any_public = true;
        } else if (std.mem.eql(u8, args[i], "--max-conns")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            i += 1;
            cfg.max_conns = std.fmt.parseInt(usize, args[i], 10) catch return error.InvalidArgument;
            if (cfg.max_conns == 0) return error.InvalidArgument;
        } else {
            return error.InvalidArgument;
        }
    }

    if (allow_hosts.items.len > 0 and cfg.allow_any_public) {
        return error.ConflictingUpstreamPolicy;
    }

    cfg.allow_hosts = try allow_hosts.toOwnedSlice(gpa);
    return cfg;
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        const msg = switch (err) {
            error.MissingArgument => "missing value for option (see `rig-proxy --help`)",
            error.InvalidListenAddress => "invalid --listen address (expected <ip>:<port> or [<ipv6>]:<port>)",
            error.InvalidArgument => "invalid CLI option (see `rig-proxy --help`)",
            error.ConflictingUpstreamPolicy => "--allow-upstream-host and --allow-any-public-upstream are mutually exclusive",
            else => @errorName(err),
        };
        var buf: [256]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "rig-proxy error: {s}\n", .{msg}) catch "rig-proxy error\n";
        std.Io.File.stderr().writeStreamingAll(init.io, line) catch {};
        return switch (err) {
            error.MissingArgument, error.InvalidListenAddress, error.InvalidArgument, error.ConflictingUpstreamPolicy => 2,
            else => 1,
        };
    };
    return 0;
}

fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var cfg = try parseArgs(gpa, args);
    defer cfg.deinit(gpa);

    if (cfg.show_help) {
        try std.Io.File.stdout().writeStreamingAll(io,
            \\rig-proxy — zero-trust immutable tarball mirror for Zig packages
            \\
            \\Usage:
            \\  rig-proxy [options]
            \\
            \\Options:
            \\  --listen <ip:port>               Listen address (IPv4 or [IPv6]:port, default 127.0.0.1:8080)
            \\  --cache-dir <dir>                Cache directory (default .rig-proxy-cache)
            \\  --allow-upstream-host <hosts>    Comma-separated allowlisted upstream hosts (recommended)
            \\  --allow-any-public-upstream      Allow any public HTTPS upstream (blocks private/loopback/metadata IPs)
            \\  --max-conns <n>                  Maximum concurrent client connections (default 64)
            \\
            \\Endpoints:
            \\  GET /healthz
            \\  GET|HEAD /p/<zig_hash>.tar.gz[?upstream=<url>]
            \\
        );
        return;
    }

    const policy = cfg.upstreamPolicy();

    try std.Io.Dir.cwd().createDirPath(io, cfg.cache_path);
    var cache_dir = try std.Io.Dir.cwd().openDir(io, cfg.cache_path, .{ .iterate = true });
    defer cache_dir.close(io);

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();

    var fetcher = try rig.fetch.Fetcher.init(gpa, rt, init.environ_map);
    defer fetcher.deinit();

    var proxy_srv: rig.proxy.ProxyServer = .{
        .gpa = gpa,
        .io = io,
        .cache_dir = cache_dir,
        .fetcher = &fetcher,
        .upstream_policy = policy,
    };
    defer proxy_srv.deinit();

    const addr = try zio.net.IpAddress.parseIp(cfg.host, cfg.port);
    const srv = try addr.listen(.{});
    defer srv.close();

    const is_ipv6 = std.mem.findScalar(u8, cfg.host, ':') != null;
    const banner = if (is_ipv6)
        try gpa.print("rig-proxy {s} listening on http://[{s}]:{d} (cache: {s}, upstream: {s}, max-conns: {d})\n", .{
            rig.version, cfg.host, cfg.port, cfg.cache_path, @tagName(policy), cfg.max_conns,
        })
    else
        try gpa.print("rig-proxy {s} listening on http://{s}:{d} (cache: {s}, upstream: {s}, max-conns: {d})\n", .{
            rig.version, cfg.host, cfg.port, cfg.cache_path, @tagName(policy), cfg.max_conns,
        });
    defer gpa.free(banner);
    try std.Io.File.stdout().writeStreamingAll(io, banner);

    var conn_sem: zio.Semaphore = .{ .permits = cfg.max_conns };
    var group: zio.Group = .init;
    defer group.cancel();

    const Handler = struct {
        fn runConn(stream: zio.net.Stream, p: *rig.proxy.ProxyServer, sem: *zio.Semaphore) void {
            defer sem.post();
            p.handleConnection(stream);
        }
    };

    while (true) {
        const stream = srv.accept(.{}) catch |err| switch (err) {
            error.Canceled => break,
            else => {
                // Brief backoff prevents busy-spinning on transient accept errors (e.g. EMFILE).
                rt.io().sleep(.fromMilliseconds(10), .awake) catch break;
                continue;
            },
        };
        conn_sem.waitUncancelable();
        group.spawn(Handler.runConn, .{ stream, &proxy_srv, &conn_sem }) catch {
            conn_sem.post();
            stream.close();
        };
    }
}

test "rig-proxy parseArgs handles IPv4, IPv6, allowlist, and rejects conflicts and invalid flags" {
    const gpa = std.testing.allocator;

    var c0 = try parseArgs(gpa, &.{ "rig-proxy", "--listen", "127.0.0.1:8088" });
    defer c0.deinit(gpa);
    try std.testing.expectEqualStrings("127.0.0.1", c0.host);
    try std.testing.expectEqual(@as(u16, 8088), c0.port);
    try std.testing.expect(c0.upstreamPolicy() == .disabled);

    var c1 = try parseArgs(gpa, &.{ "rig-proxy", "--listen", "[::1]:9090", "--allow-upstream-host", "github.com, codeberg.org", "--max-conns", "32" });
    defer c1.deinit(gpa);
    try std.testing.expectEqualStrings("::1", c1.host);
    try std.testing.expectEqual(@as(u16, 9090), c1.port);
    try std.testing.expectEqual(@as(usize, 32), c1.max_conns);
    try std.testing.expectEqual(@as(usize, 2), c1.allow_hosts.len);
    try std.testing.expect(c1.upstreamPolicy() == .allowlist);

    try std.testing.expectError(
        error.ConflictingUpstreamPolicy,
        parseArgs(gpa, &.{ "rig-proxy", "--allow-upstream-host", "github.com", "--allow-any-public-upstream" }),
    );
    try std.testing.expectError(error.InvalidArgument, parseArgs(gpa, &.{ "rig-proxy", "--max-conns", "0" }));
    try std.testing.expectError(error.InvalidListenAddress, parseArgs(gpa, &.{ "rig-proxy", "--listen", "no-port" }));
    try std.testing.expectError(error.InvalidListenAddress, parseArgs(gpa, &.{ "rig-proxy", "--listen", "::1:8080" }));
    try std.testing.expectError(error.MissingArgument, parseArgs(gpa, &.{ "rig-proxy", "--cache-dir" }));
}
