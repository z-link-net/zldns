//! DoT 与 DoH 服务端的监听与任务调度。
const std = @import("std");
const zlcore = @import("zlcore");
const config = @import("config.zig");
const cancel = @import("cancel.zig");
const forward = @import("forward.zig");
const http1 = @import("http1.zig");
const tls_server = @import("tls_server.zig");
const quic_server = @import("quic_server.zig");
const linux = std.os.linux;

const Credentials = zlcore.impl.tls_handshake.CertificateCredentials;
const Mode = enum { https, tls };

const Shared = struct {
    io: std.Io,
    cfg: config.Config.Server,
    creds: Credentials,
    upstream: std.Io.net.IpAddress,
    active: std.atomic.Value(u32) = .init(0),
};

const Listener = struct {
    server: std.Io.net.Server,
    mode: Mode,
};

const Job = struct {
    shared: *Shared,
    stream: std.Io.net.Stream,
    mode: Mode,
};

pub fn run(io: std.Io, allocator: std.mem.Allocator, cfg: config.Config.Server) !void {
    const upstream = std.Io.net.IpAddress.parse(cfg.upstream_address, cfg.upstream_port) catch
        return error.InvalidUpstreamAddress;
    const creds = Credentials.loadFromFilesWithOcsp(allocator, cfg.cert_file, cfg.key_file, cfg.ocsp_file) catch
        return error.CertificateLoadFailed;

    const page = std.heap.page_allocator;
    const shared = try page.create(Shared);
    shared.* = .{ .io = io, .cfg = cfg, .creds = creds, .upstream = upstream };

    var listeners: [64]Listener = undefined;
    var listener_count: usize = 0;
    defer {
        for (listeners[0..listener_count]) |*listener| listener.server.deinit(io);
    }
    for (cfg.addresses) |text| {
        if (cfg.https_port) |port| {
            const address = std.Io.net.IpAddress.parse(text, port) catch return error.InvalidListenAddress;
            listeners[listener_count] = .{
                .server = try address.listen(io, .{ .reuse_address = true }),
                .mode = .https,
            };
            listener_count += 1;
        }
        if (cfg.tls_port) |port| {
            const address = std.Io.net.IpAddress.parse(text, port) catch return error.InvalidListenAddress;
            listeners[listener_count] = .{
                .server = try address.listen(io, .{ .reuse_address = true }),
                .mode = .tls,
            };
            listener_count += 1;
        }
    }

    if (cfg.quic_port != null) {
        for (cfg.addresses) |text| {
            const instance = try quic_server.prepare(page, cfg, text, &shared.creds);
            quic_server.start(instance);
        }
    }

    try std.Io.File.stdout().writeStreamingAll(io, "ZLDNS_SERVER_READY\n");

    var poll_fds: [64]linux.pollfd = undefined;
    while (!cancel.requested()) {
        for (0..listener_count) |i| {
            poll_fds[i] = .{ .fd = listeners[i].server.socket.handle, .events = linux.POLL.IN, .revents = 0 };
        }
        const rc = linux.poll(&poll_fds, @intCast(listener_count), 200);
        switch (linux.errno(rc)) {
            .SUCCESS, .INTR => {},
            else => return error.PollFailed,
        }
        if (rc == 0) continue;
        for (0..listener_count) |i| {
            if (poll_fds[i].revents & linux.POLL.IN == 0) continue;
            const stream = listeners[i].server.accept(io) catch continue;
            if (shared.active.load(.acquire) >= cfg.max_inflight) {
                stream.close(io);
                continue;
            }
            const job = page.create(Job) catch |err| {
                std.log.debug("accept job allocation failed: {s}", .{@errorName(err)});
                stream.close(io);
                continue;
            };
            _ = shared.active.fetchAdd(1, .acq_rel);
            job.* = .{ .shared = shared, .stream = stream, .mode = listeners[i].mode };
            const thread = std.Thread.spawn(.{}, worker, .{job}) catch |err| {
                std.log.debug("accept worker spawn failed: {s}", .{@errorName(err)});
                stream.close(io);
                page.destroy(job);
                _ = shared.active.fetchSub(1, .acq_rel);
                continue;
            };
            thread.detach();
        }
    }
}

fn worker(job: *Job) void {
    const shared = job.shared;
    const page = std.heap.page_allocator;
    defer {
        _ = shared.active.fetchSub(1, .acq_rel);
        job.stream.close(shared.io);
        page.destroy(job);
    }
    const conn = tls_server.Conn.init(page, job.stream.socket.handle, &shared.creds);
    defer conn.deinit(page);
    conn.handshake(shared.cfg.timeout_ms) catch |err| {
        std.log.debug("handshake failed: {s}", .{@errorName(err)});
        return;
    };
    switch (job.mode) {
        .https => handleHttps(conn, shared) catch |err| std.log.debug("https connection failed: {s}", .{@errorName(err)}),
        .tls => handleTls(conn, shared) catch |err| std.log.debug("dot connection failed: {s}", .{@errorName(err)}),
    }
}

fn handleTls(conn: *tls_server.Conn, shared: *Shared) !void {
    errdefer |err| std.log.debug("dot handler failed: {s}", .{@errorName(err)});
    const timeout = shared.cfg.timeout_ms;
    var plain: [16384]u8 = undefined;
    var pending: [65535]u8 = undefined;
    var pending_len: usize = 0;
    var response: [65535]u8 = undefined;
    while (!cancel.requested()) {
        const n = conn.readPlain(timeout, &plain) catch |err| switch (err) {
            error.Timeout, error.EndOfStream => return,
            else => return error.ReadFailed,
        };
        if (n == 0) return;
        if (pending_len + n > pending.len) return error.RequestTooLarge;
        @memcpy(pending[pending_len..][0..n], plain[0..n]);
        pending_len += n;
        while (pending_len >= 2) {
            const size = std.mem.readInt(u16, pending[0..2], .big);
            if (size < 12) return error.InvalidDns;
            if (pending_len < 2 + size) break;
            const request = pending[2..][0..size];
            const reply = forward.forward(shared.upstream, timeout, request, &response) catch
                forward.servfail(request, &response) catch return;
            var length: [2]u8 = .{ @intCast(reply.len >> 8), @intCast(reply.len & 0xff) };
            try conn.writePlain(timeout, &length);
            try conn.writePlain(timeout, reply);
            const consumed = 2 + size;
            std.mem.copyForwards(u8, pending[0 .. pending_len - consumed], pending[consumed..pending_len]);
            pending_len -= consumed;
        }
    }
}

fn handleHttps(conn: *tls_server.Conn, shared: *Shared) !void {
    errdefer |err| std.log.debug("https handler failed: {s}", .{@errorName(err)});
    const page = std.heap.page_allocator;
    const timeout = shared.cfg.timeout_ms;
    const buffer = try page.alloc(u8, 65535 + http1.max_headers);
    defer page.free(buffer);
    var total: usize = 0;
    const request = while (true) {
        const parsed = http1.parseRequest(buffer[0..total]) catch |err| switch (err) {
            error.Incomplete => {
                if (total == buffer.len) return status(conn, timeout, "400 Bad Request");
                const n = conn.readPlain(timeout, buffer[total..]) catch |read_err| switch (read_err) {
                    error.Timeout, error.EndOfStream => return,
                    else => return error.ReadFailed,
                };
                if (n == 0) return;
                total += n;
                continue;
            },
            error.UnsupportedVersion => return status(conn, timeout, "505 HTTP Version Not Supported"),
            else => return status(conn, timeout, "400 Bad Request"),
        };
        break parsed;
    };

    if (!std.mem.eql(u8, request.path, shared.cfg.https_path))
        return status(conn, timeout, "404 Not Found");

    var payload_buf: [65535]u8 = undefined;
    const payload = switch (request.method) {
        .post => blk: {
            if (!request.has_length) return status(conn, timeout, "411 Length Required");
            if (!isMediaType(request.content_type)) return status(conn, timeout, "415 Unsupported Media Type");
            break :blk request.body;
        },
        .get => blk: {
            if (request.has_length and request.content_length != 0)
                return status(conn, timeout, "400 Bad Request");
            if (!std.mem.startsWith(u8, request.query, "dns="))
                return status(conn, timeout, "400 Bad Request");
            break :blk http1.decodeBase64Url(&payload_buf, request.query[4..]) catch
                return status(conn, timeout, "400 Bad Request");
        },
        .other => return status(conn, timeout, "405 Method Not Allowed"),
    };
    if (payload.len < 12) return status(conn, timeout, "400 Bad Request");

    var response: [65535]u8 = undefined;
    const reply = forward.forward(shared.upstream, timeout, payload, &response) catch
        forward.servfail(payload, &response) catch return;
    var http_response: [65535 + 512]u8 = undefined;
    const encoded = try http1.buildResponse(&http_response, "200 OK", reply);
    try conn.writePlain(timeout, encoded);
}

fn status(conn: *tls_server.Conn, timeout: u32, text: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const encoded = try http1.badRequest(&buffer, text);
    try conn.writePlain(timeout, encoded);
}

fn isMediaType(value: []const u8) bool {
    const semi = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
    const base = std.mem.trim(u8, value[0..semi], " \t");
    return std.ascii.eqlIgnoreCase(base, http1.media_type);
}
