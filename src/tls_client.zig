//! DoT 与 DoH 客户端的 TLS 交换。
const std = @import("std");
const zlcore = @import("zlcore");
const config = @import("config.zig");
const http1 = @import("http1.zig");
const quic_client = @import("quic_client.zig");
const spin = @import("spin.zig");

const tls_tcp_client = zlcore.impl.tls_client;

const TLS_BUFFER_LEN: usize = 16 * 1024 + 2048;
const max_response = 4096;
const max_http = 16384;

pub const Response = struct {
    body: []const u8,
    age: u32 = 0,
    limit: u32 = std.math.maxInt(u32),
};

fn setFd(fd_out: *i32, fd_lock: *std.atomic.Mutex, value: i32) void {
    spin.lock(fd_lock);
    fd_out.* = value;
    fd_lock.unlock();
}

pub fn exchange(
    io: std.Io,
    backend: config.Backend,
    cfg: config.Config.Encrypted,
    request: []const u8,
    out: []u8,
    fd_out: *i32,
    fd_lock: *std.atomic.Mutex,
) !Response {
    if (backend == .quic) {
        const response = try quic_client.exchange(io, cfg, request, out, fd_out, fd_lock);
        return .{ .body = response.body, .age = response.age, .limit = response.limit };
    }
    const port = cfg.getPort(backend);
    const address = std.Io.net.IpAddress.parse(cfg.address, port) catch return error.InvalidEncryptedAddress;
    var stream = address.connect(io, .{ .mode = .stream }) catch return error.EncryptedConnectionFailed;
    setFd(fd_out, fd_lock, stream.socket.handle);
    defer {
        spin.lock(fd_lock);
        fd_out.* = -1;
        stream.close(io);
        fd_lock.unlock();
    }

    const gpa = std.heap.page_allocator;
    var encrypted_read: [TLS_BUFFER_LEN]u8 = undefined;
    var encrypted_write: [TLS_BUFFER_LEN]u8 = undefined;
    var stream_reader = stream.reader(io, &encrypted_read);
    var stream_writer = stream.writer(io, &encrypted_write);

    const client = gpa.create(tls_tcp_client.Client) catch return error.OutOfMemory;
    defer gpa.destroy(client);
    client.init(io, &stream_reader.interface, &stream_writer.interface, gpa, .{
        .server_name = cfg.server_name,
        .alpn = switch (backend) {
            .https => "http/1.1",
            .tls => null,
            else => return error.QuicNotImplemented,
        },
        .ca_file = cfg.ca_file,
        .min_rsa_bits = cfg.min_rsa_bits,
        .allow_rsa = cfg.allow_rsa,
        .allow_ecdsa = cfg.allow_ecdsa,
        .allow_ed25519 = cfg.allow_ed25519,
        .allow_mldsa = cfg.allow_mldsa,
        .require_ocsp = cfg.require_ocsp,
        .crl_file = cfg.crl_file,
    }) catch |err| {
        std.log.debug("tls client init failed: {s}", .{@errorName(err)});
        return err;
    };
    client.handshake() catch |err| {
        std.log.debug("tls handshake failed: {s}", .{@errorName(err)});
        return err;
    };

    return switch (backend) {
        .tls => dotExchange(client, request, out),
        .https => dohExchange(client, cfg, request, out),
        else => error.QuicNotImplemented,
    };
}

fn dotExchange(client: *tls_tcp_client.Client, request: []const u8, out: []u8) !Response {
    var length: [2]u8 = .{ @intCast(request.len >> 8), @intCast(request.len & 0xff) };
    try client.writeAll(&length);
    try client.writeAll(request);

    try client.readSliceAll(&length);
    const size = std.mem.readInt(u16, &length, .big);
    if (size < 12 or size > max_response) return error.InvalidEncryptedResponse;
    try client.readSliceAll(out[0..size]);
    return .{ .body = out[0..size] };
}

fn dohExchange(client: *tls_tcp_client.Client, cfg: config.Config.Encrypted, request: []const u8, out: []u8) !Response {
    var request_buf: [max_response + 512]u8 = undefined;
    const encoded = try http1.buildPost(&request_buf, cfg.server_name, cfg.path, request);
    try client.writeAll(encoded);

    const response_buf = std.heap.page_allocator.alloc(u8, max_http) catch return error.OutOfMemory;
    defer std.heap.page_allocator.free(response_buf);
    var total: usize = 0;
    while (true) {
        const response = http1.parseResponse(response_buf[0..total], out) catch |err| switch (err) {
            error.Incomplete => {
                if (total == response_buf.len) return error.InvalidEncryptedResponse;
                const n = try client.readSliceShort(response_buf[total..]);
                if (n == 0) return error.InvalidEncryptedResponse;
                total += n;
                continue;
            },
            else => return error.InvalidEncryptedResponse,
        };
        if (response.status != 200) return error.EncryptedHttpStatus;
        return .{ .body = response.body, .age = response.age, .limit = response.limit };
    }
}
