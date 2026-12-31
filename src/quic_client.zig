//! DoQ 客户端的查询交换。
const std = @import("std");
const zlcore = @import("zlcore");
const config = @import("config.zig");
const cancel = @import("cancel.zig");
const net = @import("net_util.zig");
const tls = zlcore.quic.client_tls;
const linux = std.os.linux;

const zlquic = zlcore.quic.zlquic;
const NativeConnection = zlquic.engine.connection.NativeConnection;
const CryptoLevel = zlquic.engine.connection.CryptoLevel;
const ConnectionId = zlquic.engine.trait.ConnectionId;
const RemoteAddr = zlquic.engine.trait.RemoteAddr;
const transport_params = zlquic.engine.transport_params;
const DefaultCryptoProvider = zlquic.crypto_provider.DefaultCryptoProvider;

const max_datagram = 2048;
const max_response = 4096;
const max_seconds = 30;

pub const Response = struct {
    body: []const u8,
    age: u32 = 0,
    limit: u32 = std.math.maxInt(u32),
};

const Ctx = struct {
    tls: *tls.QuicClientTls,
    allocator: std.mem.Allocator,
    response: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    ready: bool = false,
    done: bool = false,
    closed: bool = false,
    stream_id: i64 = -1,
};

pub fn exchange(
    io: std.Io,
    cfg: config.Config.Encrypted,
    request: []const u8,
    out: []u8,
    fd_out: *i32,
    fd_lock: *std.atomic.Mutex,
) !Response {
    const address = std.Io.net.IpAddress.parse(cfg.address, cfg.getPort(.quic)) catch return error.InvalidEncryptedAddress;
    const family: u32 = switch (address) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    const rc = linux.socket(family, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.EncryptedConnectionFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    const sock = toSockaddr(address);
    if (linux.errno(linux.connect(fd, @ptrCast(&sock.storage), sock.len)) != .SUCCESS)
        return error.EncryptedConnectionFailed;
    setFd(fd_out, fd_lock, fd);
    defer {
        spinLock(fd_lock);
        fd_out.* = -1;
        _ = linux.close(fd);
        fd_lock.unlock();
    }

    const allocator = std.heap.page_allocator;
    var crypto = DefaultCryptoProvider.init(allocator);
    var dcid_bytes: [8]u8 = undefined;
    var scid_bytes: [8]u8 = undefined;
    try tls.fillRandom(&dcid_bytes);
    try tls.fillRandom(&scid_bytes);
    const dcid = ConnectionId.init(&dcid_bytes);
    const scid = ConnectionId.init(&scid_bytes);

    var tls_client = try tls.QuicClientTls.init(io, allocator, cfg.ca_file, true);
    tls_client.peer_name = cfg.server_name;
    tls_client.policy = .{
        .min_rsa_bits = cfg.min_rsa_bits,
        .allow_rsa = cfg.allow_rsa,
        .allow_ecdsa = cfg.allow_ecdsa,
        .allow_ed25519 = cfg.allow_ed25519,
        .allow_mldsa = cfg.allow_mldsa,
        .require_ocsp = cfg.require_ocsp,
        .crl_file = cfg.crl_file,
    };
    var ctx = Ctx{ .tls = &tls_client, .allocator = allocator };
    defer ctx.response.deinit(allocator);

    var now = net.nowNs();
    const conn = try NativeConnection.initClient(
        allocator,
        scid,
        dcid,
        remoteFromIp(address),
        crypto.provider(),
        .{
            .ctx = &ctx,
            .on_crypto_data = onCryptoData,
            .on_stream_data = onStreamData,
            .on_handshake_done = onHandshakeDone,
            .on_close = onClose,
        },
        now,
        .cubic,
    );
    defer conn.deinit();

    var tp_buf: [256]u8 = undefined;
    const tp_bytes = try transport_params.encodeClient(&tp_buf, .{}, scid);
    var ch_buf: [4096]u8 = undefined;
    const ch_len = try tls_client.buildClientHello(&ch_buf, cfg.server_name, tp_bytes);
    try conn.submitCryptoData(.initial, ch_buf[0..ch_len]);
    conn.postTxFlush();

    const started = net.nowNs();
    var recv_buf: [max_datagram]u8 = undefined;
    while (!cancel.requested() and !ctx.done and !ctx.closed) {
        if (net.nowNs() -| started > max_seconds * 1_000_000_000) return error.Timeout;
        if (ctx.ready and ctx.stream_id < 0) {
            const stream_id = conn.openBidiStream() catch return error.EncryptedConnectionFailed;
            ctx.stream_id = stream_id;
            var frame: [max_response + 2]u8 = undefined;
            if (request.len > max_response) return error.InvalidEncryptedResponse;
            std.mem.writeInt(u16, frame[0..2], @intCast(request.len), .big);
            @memcpy(frame[2..][0..request.len], request);
            conn.sendStreamData(stream_id, frame[0 .. request.len + 2], true) catch return error.EncryptedConnectionFailed;
        }

        now = net.nowNs();
        if (conn.recoveryDeadline()) |deadline| {
            if (now >= deadline) conn.handleTimeout(net.nowNs());
        }
        sendPending(fd, conn);

        const wait_ms: u32 = blk: {
            const deadline = conn.recoveryDeadline() orelse (net.nowNs() + 50 * std.time.ns_per_ms);
            const current = net.nowNs();
            const delta = if (deadline > current) deadline - current else 0;
            break :blk @intCast(@min(@max(delta / std.time.ns_per_ms, 1), 50));
        };
        net.waitReadable(fd, wait_ms) catch |err| switch (err) {
            error.Timeout => continue,
            else => return error.EncryptedConnectionFailed,
        };
        const received = linux.recvfrom(fd, &recv_buf, recv_buf.len, 0, null, null);
        switch (linux.errno(received)) {
            .SUCCESS => {
                const n: usize = @intCast(received);
                if (n > 0) conn.ingestDatagram(recv_buf[0..n], net.nowNs()) catch |err| switch (err) {
                    error.AuthenticationFailed, error.KeyNotAvailable => std.log.debug("quic drop early packet: {s}", .{@errorName(err)}),
                    else => {
                        std.log.debug("quic ingest error: {s}", .{@errorName(err)});
                        return error.EncryptedConnectionFailed;
                    },
                };
            },
            .INTR, .AGAIN => continue,
            else => return error.EncryptedConnectionFailed,
        }
    }
    if (!ctx.done) return error.Timeout;

    const message = ctx.response.items;
    if (message.len < 2) return error.InvalidEncryptedResponse;
    const size = std.mem.readInt(u16, message[0..2], .big);
    if (@as(usize, size) + 2 != message.len or size < 12 or size > out.len) return error.InvalidEncryptedResponse;
    @memcpy(out[0..size], message[2..]);
    return .{ .body = out[0..size] };
}

fn onCryptoData(ctx_ptr: ?*anyopaque, conn: *NativeConnection, level: CryptoLevel, data: []const u8) anyerror!void {
    const ctx: *Ctx = @ptrCast(@alignCast(ctx_ptr orelse return));
    switch (level) {
        .initial => {
            try ctx.tls.processServerHello(data);
            try conn.installHandshakeKeys(
                ctx.tls.hs_rx.key,
                ctx.tls.hs_rx.iv,
                ctx.tls.hs_rx.hp,
                ctx.tls.hs_tx.key,
                ctx.tls.hs_tx.iv,
                ctx.tls.hs_tx.hp,
            );
        },
        .handshake => {
            const client_finished = ctx.tls.processHandshakeFlight(data) catch |err| switch (err) {
                error.ServerFinishedNotFound => return,
                else => return err,
            };
            if (ctx.tls.server_transport_params) |params| {
                conn.applyPeerTransportParams(try transport_params.decodeServer(ctx.allocator, params));
            }
            try conn.submitCryptoData(.handshake, client_finished);
            try conn.installAppKeys(
                ctx.tls.s_ap_traffic,
                ctx.tls.c_ap_traffic,
                ctx.tls.app_rx.key,
                ctx.tls.app_rx.iv,
                ctx.tls.app_rx.hp,
                ctx.tls.app_tx.key,
                ctx.tls.app_tx.iv,
                ctx.tls.app_tx.hp,
            );
        },
        .application => {
            // 后握手 CRYPTO（NewSessionTicket 等）：解析失败不影响当前查询。
            ctx.tls.processPostHandshakeCrypto(data) catch |err| {
                std.log.debug("post-handshake crypto ignored: {s}", .{@errorName(err)});
            };
        },
    }
}

fn onStreamData(ctx_ptr: ?*anyopaque, _: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void {
    const ctx: *Ctx = @ptrCast(@alignCast(ctx_ptr orelse return));
    if (stream_id != ctx.stream_id) return;
    if (ctx.response.items.len + data.len > max_response + 2) return error.InvalidEncryptedResponse;
    try ctx.response.appendSlice(ctx.allocator, data);
    if (fin) ctx.done = true;
}

fn onHandshakeDone(ctx_ptr: ?*anyopaque, _: *NativeConnection) void {
    const ctx: *Ctx = @ptrCast(@alignCast(ctx_ptr orelse return));
    ctx.ready = true;
}

fn onClose(ctx_ptr: ?*anyopaque, _: *NativeConnection) void {
    const ctx: *Ctx = @ptrCast(@alignCast(ctx_ptr orelse return));
    ctx.closed = true;
}

fn sendPending(fd: i32, conn: *NativeConnection) void {
    while (conn.peekPendingTx()) |pending| {
        const sent = linux.sendto(fd, pending.data[0..pending.len].ptr, pending.len, 0, null, 0);
        if (linux.errno(sent) != .SUCCESS) break;
        conn.consumePendingTxAt(net.nowNs());
    }
    conn.postTxFlush();
}

fn remoteFromIp(address: std.Io.net.IpAddress) RemoteAddr {
    return switch (address) {
        .ip4 => |ip| .{
            .ip = std.mem.readInt(u32, &ip.bytes, .big),
            .port = ip.port,
            .family = .ipv4,
        },
        .ip6 => |ip| .{
            .port = ip.port,
            .family = .ipv6,
            .ip6 = ip.bytes,
        },
    };
}

const SockAddr = struct {
    storage: linux.sockaddr.storage,
    len: linux.socklen_t,
};

fn toSockaddr(address: std.Io.net.IpAddress) SockAddr {
    var storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    switch (address) {
        .ip4 => |ip| {
            const in: *linux.sockaddr.in = @ptrCast(@alignCast(&storage));
            in.* = .{
                .port = std.mem.nativeToBig(u16, ip.port),
                .addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, &ip.bytes, .big)),
            };
            return .{ .storage = storage, .len = @sizeOf(linux.sockaddr.in) };
        },
        .ip6 => |ip| {
            const in6: *linux.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            in6.* = .{
                .port = std.mem.nativeToBig(u16, ip.port),
                .flowinfo = ip.flow,
                .addr = ip.bytes,
                .scope_id = 0,
            };
            return .{ .storage = storage, .len = @sizeOf(linux.sockaddr.in6) };
        },
    }
}

fn setFd(fd_out: *i32, fd_lock: *std.atomic.Mutex, value: i32) void {
    spinLock(fd_lock);
    fd_out.* = value;
    fd_lock.unlock();
}

fn spinLock(lock: *std.atomic.Mutex) void {
    while (!lock.tryLock()) std.Thread.yield() catch |err| {
        std.log.debug("thread yield failed: {s}", .{@errorName(err)});
    };
}
