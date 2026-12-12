//! TOML 配置的解析与默认值。
const std = @import("std");
const toml = @import("toml");
const dns = @import("zlcore").dns.query;

pub const Backend = enum {
    zlstack,
    posix,
    both,
    https,
    tls,
    quic,

    pub fn encrypted(self: Backend) bool {
        return switch (self) {
            .https, .tls, .quic => true,
            else => false,
        };
    }
};

pub const RecordType = enum {
    a,
    aaaa,
    both,

    pub fn queries(self: RecordType) []const dns.QueryType {
        return switch (self) {
            .a => &.{.a},
            .aaaa => &.{.aaaa},
            .both => &.{ .a, .aaaa },
        };
    }
};

pub const Config = struct {
    backend: Backend = .zlstack,
    record_type: RecordType = .a,
    timeout_ms: u32 = 5000,
    diagnostics: bool = false,
    posix: Posix = .{},
    zlstack: Zlstack = .{},
    encrypted: Encrypted = .{},
    cache: Cache = .{},
    server: Server = .{},

    pub const Server = struct {
        addresses: []const []const u8 = &.{"127.0.0.1"}, // allow-hardcoded: 服务默认回环监听，可配置覆盖
        https_port: ?u16 = null,
        tls_port: ?u16 = null,
        quic_port: ?u16 = null,
        https_path: []const u8 = "/dns-query",
        cert_file: []const u8 = "",
        key_file: []const u8 = "",
        ocsp_file: ?[]const u8 = null,
        upstream_address: []const u8 = "",
        upstream_port: u16 = 53,
        timeout_ms: u32 = 5000,
        max_inflight: u16 = 128,

        pub fn validate(self: Server) !void {
            if (self.https_port == null and self.tls_port == null and self.quic_port == null)
                return error.MissingListeners;
            if (self.https_port != null and self.https_port == self.tls_port)
                return error.DuplicateTcpPort;
            if (self.https_port == 0 or self.tls_port == 0 or self.quic_port == 0 or self.upstream_port == 0)
                return error.InvalidPort;
            if (self.addresses.len == 0 or self.addresses.len > 16 or
                self.timeout_ms == 0 or self.timeout_ms > 60000 or
                self.max_inflight == 0 or self.max_inflight > 4096) return error.InvalidServerLimits;
            for (self.addresses) |address| {
                _ = std.Io.net.IpAddress.parse(address, 0) catch return error.InvalidListenAddress;
            }
            _ = std.Io.net.IpAddress.parse(self.upstream_address, 0) catch return error.InvalidUpstreamAddress;
            for ([_][]const u8{ self.cert_file, self.key_file }) |value| {
                if (value.len == 0 or std.mem.indexOfScalar(u8, value, 0) != null) return error.InvalidServerPaths;
            }
            if (self.ocsp_file) |path| {
                if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidServerPaths;
            }
            if (self.https_port != null) {
                if (self.https_path.len == 0 or self.https_path[0] != '/') return error.InvalidHttpsPath;
                for (self.https_path) |ch| {
                    if (ch <= 0x20 or ch >= 0x7f or ch == '?' or ch == '#')
                        return error.InvalidHttpsPath;
                }
            }
        }
    };

    pub const Encrypted = struct {
        address: []const u8 = "",
        server_name: []const u8 = "",
        port: ?u16 = null,
        path: []const u8 = "/dns-query",
        ca_file: ?[]const u8 = null,
        min_rsa_bits: u16 = 2048,
        allow_rsa: bool = true,
        allow_ecdsa: bool = true,
        allow_ed25519: bool = true,
        allow_mldsa: bool = false,
        require_ocsp: bool = false,
        crl_file: ?[]const u8 = null,

        pub fn getPort(self: Encrypted, backend: Backend) u16 {
            return self.port orelse if (backend == .https) 443 else 853;
        }

        fn validate(self: Encrypted, backend: Backend) !void {
            _ = std.Io.net.IpAddress.parse(self.address, 0) catch return error.InvalidEncryptedAddress;
            if (self.getPort(backend) == 0 or self.server_name.len == 0 or self.server_name.len > 253)
                return error.InvalidEncryptedConfig;
            for (self.server_name) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '-') return error.InvalidServerName;
            }
            if (self.ca_file) |path| {
                if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidCaFile;
            }
            if (self.crl_file) |path| {
                if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidCrlFile;
                if (!self.allow_mldsa) return error.CrlRequiresMldsa;
            }
            if (self.min_rsa_bits < 2048 or self.min_rsa_bits > 16384) return error.InvalidRsaBits;
            if (!self.allow_rsa and !self.allow_ecdsa and !self.allow_ed25519 and !self.allow_mldsa)
                return error.NoAllowedSignatureAlgorithms;
            if (self.require_ocsp and (!self.allow_mldsa or self.ca_file == null))
                return error.OcspRequiresMldsaAndCaFile;
            if (backend == .https) {
                if (self.path.len == 0 or self.path[0] != '/') return error.InvalidHttpsPath;
                for (self.path) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidHttpsPath;
            }
        }
    };

    pub const Cache = struct {
        directory: ?[]const u8 = null,
        capacity: u16 = 256,
        max_ttl: u32 = 3600,
    };

    pub const Posix = struct {
        servers: []const []const u8 = &.{},
        timeout_ms: u32 = 1000,
        attempts: u8 = 2,

        pub fn parseServers(self: Posix, out: *[dns.max_upstreams]dns.Server) ![]const dns.Server {
            if (self.servers.len > out.len or self.timeout_ms < 100 or self.timeout_ms > 5000 or
                self.attempts == 0 or self.attempts > dns.max_attempts_per_upstream) return error.InvalidPosixConfig;
            for (self.servers, out[0..self.servers.len]) |value, *server| {
                const net = std.Io.net;
                const address = net.IpAddress.parse(value, 53) catch try net.IpAddress.parseLiteral(value);
                server.* = switch (address) {
                    .ip4 => |ip| blk: {
                        if (ip.port == 0) return error.InvalidPosixServer;
                        break :blk .{ .ip = std.mem.readInt(u32, &ip.bytes, .big), .port = ip.port };
                    },
                    .ip6 => |ip| blk: {
                        const port = if (ip.port == 0 and std.mem.endsWith(u8, value, "]")) 53 else ip.port;
                        if (port == 0 or ip.isLinkLocal()) return error.InvalidPosixServer;
                        if (net.Ip4Address.fromIp6(ip)) |mapped|
                            break :blk .{ .ip = std.mem.readInt(u32, &mapped.bytes, .big), .port = port };
                        break :blk .{ .ip6 = ip.bytes, .port = port };
                    },
                };
            }
            return out[0..self.servers.len];
        }
    };

    pub const Zlstack = struct { ipc_path: ?[]const u8 = null };

    pub fn validate(self: Config) !void {
        if (self.timeout_ms == 0 or self.timeout_ms > 60000) return error.InvalidTimeout;
        if (self.backend.encrypted()) try self.encrypted.validate(self.backend);
        if (self.cache.directory) |dir| {
            if (dir.len == 0 or std.mem.indexOfScalar(u8, dir, 0) != null or
                self.cache.capacity == 0 or self.cache.capacity > 4096 or self.cache.max_ttl == 0) return error.InvalidCacheConfig;
        }
        if (self.zlstack.ipc_path) |path| {
            const capacity = @sizeOf(@FieldType(std.os.linux.sockaddr.un, "path"));
            if (path.len == 0 or path.len >= capacity or std.mem.indexOfScalar(u8, path, 0) != null)
                return error.InvalidIpcPath;
        }
    }
};

pub fn parse(allocator: std.mem.Allocator, input: []const u8) !toml.Parsed(Config) {
    var parser = toml.Parser(Config).init(allocator);
    defer parser.deinit();
    return parser.parseString(input);
}

test "config: TOML selects both transports and distinct settings" {
    const parsed = try parse(std.testing.allocator,
        \\backend = "both"
        \\record_type = "both"
        \\timeout_ms = 9000
        \\[posix]
        \\servers = ["127.0.0.1:5353", "[::1]"]
        \\timeout_ms = 800
        \\attempts = 3
        \\[zlstack]
        \\ipc_path = "/tmp/zldns-test.sock"
    );
    defer parsed.deinit();
    const cfg = parsed.value;
    try cfg.validate();
    try std.testing.expectEqual(Backend.both, cfg.backend);
    try std.testing.expectEqual(RecordType.both, cfg.record_type);
    try std.testing.expectEqual(@as(u32, 9000), cfg.timeout_ms);
    try std.testing.expectEqualStrings("/tmp/zldns-test.sock", cfg.zlstack.ipc_path.?);
    var storage: [dns.max_upstreams]dns.Server = undefined;
    const servers = try cfg.posix.parseServers(&storage);
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    try std.testing.expectEqual(@as(u16, 5353), servers[0].port);
    try std.testing.expectEqual(@as(u16, 53), servers[1].port);
    try std.testing.expectEqual(std.Io.net.Ip6Address.loopback(53).bytes, servers[1].ip6.?);
}

test "config: invalid backend and upstream port are rejected" {
    try std.testing.expectError(error.InvalidValueType, parse(std.testing.allocator, "backend = \"kernel\""));
    const cfg: Config.Posix = .{ .servers = &.{"127.0.0.1:0"} };
    var storage: [dns.max_upstreams]dns.Server = undefined;
    try std.testing.expectError(error.InvalidPosixServer, cfg.parseServers(&storage));
}

test "config: encrypted signature policy rejects weak settings" {
    const parsed = try parse(std.testing.allocator,
        \\backend = "tls"
        \\[encrypted]
        \\address = "127.0.0.1"
        \\server_name = "localhost"
        \\min_rsa_bits = 1024
    );
    defer parsed.deinit();
    try std.testing.expectError(error.InvalidRsaBits, parsed.value.validate());
}

test "config: secure server permits sharing a TCP and UDP port" {
    const parsed = try parse(std.testing.allocator,
        \\[server]
        \\addresses = ["127.0.0.1", "::1"]
        \\https_port = 8443
        \\tls_port = 8853
        \\quic_port = 8853
        \\cert_file = "cert.pem"
        \\key_file = "key.pem"
        \\upstream_address = "::1"
    );
    defer parsed.deinit();
    var server = parsed.value.server;
    try server.validate();
    try std.testing.expectEqual(@as(?u16, 8853), server.quic_port);
    server.https_port = server.tls_port;
    try std.testing.expectError(error.DuplicateTcpPort, server.validate());
    try std.testing.expectError(error.MissingListeners, Config.Server.validate(.{}));
}
