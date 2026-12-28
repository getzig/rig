//! Core library root for `rig` — a Zig-native package manager companion for Zig 0.17+.

const std = @import("std");
pub const version = @import("build_options").version;

// Foundation: filesystem, hashing, SemVer, ZON & auth
pub const fs_util = @import("fs_util.zig");
pub const hash = @import("hash.zig");
pub const semver = @import("semver.zig");
pub const zon = @import("zon.zig");
pub const auth = @import("auth.zig");

// Declarative manifests, lockfile & pure domain logic
pub const manifest = @import("manifest.zig");
pub const lock = @import("lock.zig");
pub const graph = @import("graph.zig");
pub const solver = @import("solver.zig");
pub const workspace = @import("workspace.zig");
pub const patch = @import("patch.zig");
pub const inspect = @import("inspect.zig");
pub const audit = @import("audit.zig");
pub const lock_builder = @import("lock_builder.zig");

// I/O, storage, federated index & mirror proxy
pub const archive = @import("archive.zig");
pub const fetch = @import("fetch.zig");
pub const index = @import("index.zig");
pub const store = @import("store.zig");
pub const proxy = @import("proxy.zig");
pub const git_resolve = @import("git_resolve.zig");
pub const toolchain = @import("toolchain.zig");

// High-level project workflows
pub const sync = @import("sync.zig");
pub const ops = @import("ops.zig");

test {
    std.testing.refAllDecls(@This());
}
