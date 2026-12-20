//! DoQ 服务端的监听与请求分发。
const std = @import("std");
const zlcore = @import("zlcore");
const config = @import("config.zig");
const cancel = @import("cancel.zig");
const forward = @import("forward.zig");
const net = @import("netutil.zig");
const spin = @import("spin.zig");
const linux = std.os.linux;

const zlquic = zlcore.quic.zlquic;
const QuicConfig = zlquic.config.QuicConfig;
const UdpDatagram = zlquic.transport_provider.UdpDatagram;
const TransmitDatagram = zlquic.engine.trait.TransmitDatagram;
const RemoteAddr = zlquic.engine.trait.RemoteAddr;
const NativeConnection = zlquic.engine.connection.NativeConnection;
const RawStreamSink = zlcore.quic.facade.RawStreamSink;
const TlsProvider = zlcore.quic.tls_handshake_provider.QuicTlsHandshakeProvider;
const Credentials = zlcore.impl.tls_handshake.CertificateCredentials;

const slot_count = 32;
const slot_size = 2048;
const max_dns = 65535;
const worker_count = 4;
const doq_protocol_error: u64 = 2;
const max_conn_buffered = 4 * max_dns;
const max_pending_jobs = 1024;
const max_queued_job_bytes = 8 * 1024 * 1024;
const max_pending_completions = 1024;
const max_queued_completion_bytes = 8 * 1024 * 1024;

fn streamBudgetAllows(state: *const ConnState, list: *const std.ArrayListUnmanaged(u8), len: usize) bool {
    if (len > max_dns or list.items.len > max_dns - len) return false;
    if (state.buffered_bytes > max_conn_buffered -| len) return false;
    return len <= max_conn_buffered - state.buffered_bytes;
}

fn queueAllows(count: usize, used_bytes: usize, len: usize, max_count: usize, max_bytes: usize) bool {
    if (count >= max_count or used_bytes > max_bytes) return false;
    return len <= max_bytes - used_bytes;
}

pub const Instance = struct {
    fd: i32,
    family: u32,
    port: u16,
    cfg: config.Config.Server,
    upstream: std.Io.net.IpAddress,
    provider: *TlsProvider,
    allocator: std.mem.Allocator,
};

const ConnState = struct {
    alive: std.atomic.Value(bool) = .init(true),
    streams: std.AutoHashMapUnmanaged(i64, std.ArrayListUnmanaged(u8)) = .{},
    buffered_bytes: usize = 0,
};

const Job = struct {
    conn: *NativeConnection,
    state: *ConnState,
    stream_id: i64,
    request: []u8,
};

const Completion = struct {
    conn: *NativeConnection,
    state: *ConnState,
    stream_id: i64,
    response: []u8,
};

const SinkCtx = struct {
    allocator: std.mem.Allocator,
    upstream: std.Io.net.IpAddress,
    timeout_ms: u32,
    lock: std.atomic.Mutex = .unlocked,
    stop: bool = false,
    jobs: std.ArrayListUnmanaged(Job) = .{ .items = &.{}, .capacity = 0 },
    queued_job_bytes: usize = 0,
    completions: std.ArrayListUnmanaged(Completion) = .{ .items = &.{}, .capacity = 0 },
    queued_completion_bytes: usize = 0,
    states: std.AutoHashMapUnmanaged(*NativeConnection, *ConnState) = .{},
    state_list: std.ArrayListUnmanaged(*ConnState) = .{ .items = &.{}, .capacity = 0 },
    workers: [worker_count]std.Thread = undefined,
    started: usize = 0,
};

pub fn prepare(allocator: std.mem.Allocator, cfg: config.Config.Server, address_text: []const u8, creds: *const Credentials) !*Instance {
    const address = std.Io.net.IpAddress.parse(address_text, cfg.quic_port.?) catch return error.InvalidListenAddress;
    const family: u32 = switch (address) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    const fd = try bindUdp(address, cfg.quic_port.?);
    errdefer _ = linux.close(fd);
    const provider = TlsProvider.createFromCredentials(allocator, creds) catch
        return error.CertificateLoadFailed;
    provider.alpn = .doq;
    errdefer provider.destroy();
    const instance = try allocator.create(Instance);
    instance.* = .{
        .fd = fd,
        .family = family,
        .port = cfg.quic_port.?,
        .cfg = cfg,
        .upstream = std.Io.net.IpAddress.parse(cfg.upstream_address, cfg.upstream_port) catch return error.InvalidUpstreamAddress,
        .provider = provider,
        .allocator = allocator,
    };
    return instance;
}

pub fn start(instance: *Instance) void {
    const thread = std.Thread.spawn(.{}, run, .{instance}) catch |err| {
        std.log.debug("doq worker spawn failed: {s}", .{@errorName(err)});
        _ = linux.close(instance.fd);
        instance.provider.destroy();
        instance.allocator.destroy(instance);
        return;
    };
    thread.detach();
}

fn run(instance: *Instance) void {
    runInner(instance) catch |err| std.log.debug("doq worker failed: {s}", .{@errorName(err)});
    _ = linux.close(instance.fd);
    instance.provider.destroy();
    instance.allocator.destroy(instance);
}

fn runInner(instance: *Instance) !void {
    const allocator = instance.allocator;
    var ctx = SinkCtx{
        .allocator = allocator,
        .upstream = instance.upstream,
        .timeout_ms = instance.cfg.timeout_ms,
    };
    defer {
        spin.lock(&ctx.lock);
        ctx.stop = true;
        ctx.lock.unlock();
        for (ctx.workers[0..ctx.started]) |thread| thread.join();
        for (ctx.state_list.items) |state| {
            var it = state.streams.valueIterator();
            while (it.next()) |list| list.deinit(allocator);
            state.streams.deinit(allocator);
            allocator.destroy(state);
        }
        ctx.state_list.deinit(allocator);
        ctx.states.deinit(allocator);
        for (ctx.jobs.items) |job| allocator.free(job.request);
        ctx.jobs.deinit(allocator);
        for (ctx.completions.items) |done| allocator.free(done.response);
        ctx.completions.deinit(allocator);
    }
    for (&ctx.workers) |*worker| {
        worker.* = try std.Thread.spawn(.{}, workerMain, .{&ctx});
        ctx.started += 1;
    }

    const quic_cfg: QuicConfig = .{
        .max_connections = instance.cfg.max_inflight,
        .max_streams_bidi = 256,
        .max_streams_uni = 8,
        .idle_timeout_ms = @max(@as(u64, instance.cfg.timeout_ms) * 4, 30000),
        .handshake_timeout_ms = instance.cfg.timeout_ms,
        .local_port = instance.port,
    };
    const engine = try zlcore.quic.facade.createRawEngine(
        allocator,
        quic_cfg,
        instance.provider.provider(),
        .{ .ctx = &ctx, .on_bidi_data = onBidiData, .on_reset = onReset, .on_close = onClose },
    );
    defer {
        engine.beginDrain();
        engine.deinit();
    }

    var recv_buf: [slot_size]u8 = undefined;
    var slot_data: [slot_count][slot_size]u8 = undefined;
    var slots: [slot_count]TransmitDatagram = undefined;
    for (&slots, 0..) |*slot, i| slot.* = .{ .data = &slot_data[i], .dst_addr = .{} };

    while (!cancel.requested()) {
        const now = net.nowNs();
        if (engine.nextDeadline()) |deadline| {
            if (now >= deadline) engine.onTimeout(net.nowNs());
        }
        const wait_ms: i32 = blk: {
            const deadline = engine.nextDeadline() orelse (net.nowNs() + 50 * std.time.ns_per_ms);
            const current = net.nowNs();
            const delta_ns = if (deadline > current) deadline - current else 0;
            break :blk @intCast(@min(delta_ns / std.time.ns_per_ms, 50));
        };
        var poll_fd = [1]linux.pollfd{.{ .fd = instance.fd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&poll_fd, 1, @intCast(wait_ms));
        if (linux.errno(rc) == .SUCCESS and rc > 0 and poll_fd[0].revents & linux.POLL.IN != 0) {
            var storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var length: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
            const received = linux.recvfrom(instance.fd, &recv_buf, recv_buf.len, 0, @ptrCast(&storage), &length);
            if (linux.errno(received) == .SUCCESS) {
                const n: usize = @intCast(received);
                if (n > 0) {
                    const remote = remoteFromSockaddr(instance.family, &storage);
                    var datagrams = [_]UdpDatagram{.{
                        .data = recv_buf[0..n],
                        .remote_addr = remote,
                        .local_port = instance.port,
                    }};
                    _ = engine.ingestBatch(&datagrams, net.nowNs()) catch |err| blk: {
                        std.log.debug("doq ingest failed: {s}", .{@errorName(err)});
                        break :blk 0;
                    };
                }
            }
        }
        drainTransmit(instance, engine, &slots);
        drainCompletions(&ctx, engine);
    }
}

fn workerMain(ctx: *SinkCtx) void {
    while (true) {
        spin.lock(&ctx.lock);
        if (ctx.stop) {
            ctx.lock.unlock();
            return;
        }
        const job: ?Job = if (ctx.jobs.items.len > 0) ctx.jobs.swapRemove(0) else null;
        if (job) |popped| ctx.queued_job_bytes -|= popped.request.len;
        ctx.lock.unlock();
        if (job == null) {
            sleepShort();
            continue;
        }
        const current = job.?;
        const response = forwardResponse(ctx, current.request);
        ctx.allocator.free(current.request);
        if (response) |body| {
            spin.lock(&ctx.lock);
            if (ctx.stop) {
                ctx.lock.unlock();
                ctx.allocator.free(body);
                return;
            }
            if (!queueAllows(ctx.completions.items.len, ctx.queued_completion_bytes, body.len, max_pending_completions, max_queued_completion_bytes)) {
                ctx.lock.unlock();
                ctx.allocator.free(body);
                continue;
            }
            ctx.completions.append(ctx.allocator, .{
                .conn = current.conn,
                .state = current.state,
                .stream_id = current.stream_id,
                .response = body,
            }) catch {
                ctx.lock.unlock();
                ctx.allocator.free(body);
                continue;
            };
            ctx.queued_completion_bytes += body.len;
            ctx.lock.unlock();
        }
    }
}

fn forwardResponse(ctx: *SinkCtx, request: []const u8) ?[]u8 {
    const response = ctx.allocator.alloc(u8, max_dns) catch return null;
    const reply = forward.forward(ctx.upstream, ctx.timeout_ms, request, response) catch
        forward.servfail(request, response) catch {
        ctx.allocator.free(response);
        return null;
    };
    const body = ctx.allocator.dupe(u8, reply) catch {
        ctx.allocator.free(response);
        return null;
    };
    ctx.allocator.free(response);
    return body;
}

fn drainCompletions(ctx: *SinkCtx, engine: zlcore.quic.facade.QuicEngineV2) void {
    spin.lock(&ctx.lock);
    var completed = ctx.completions;
    ctx.completions = .{ .items = &.{}, .capacity = 0 };
    ctx.queued_completion_bytes = 0;
    ctx.lock.unlock();
    for (completed.items) |done| {
        defer ctx.allocator.free(done.response);
        if (!done.state.alive.load(.acquire)) continue;
        if (done.conn.gate.state != .established) continue;
        const frame = ctx.allocator.alloc(u8, done.response.len + 2) catch continue;
        defer ctx.allocator.free(frame);
        std.mem.writeInt(u16, frame[0..2], @intCast(done.response.len), .big);
        @memcpy(frame[2..], done.response);
        _ = engine.streamWrite(done.conn.scid, done.stream_id, frame, true) catch |err| {
            std.log.debug("doq response failed: {s}", .{@errorName(err)});
        };
    }
    completed.deinit(ctx.allocator);
}

fn onBidiData(ctx_ptr: ?*anyopaque, conn: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void {
    const ctx: *SinkCtx = @ptrCast(@alignCast(ctx_ptr.?));
    const state = stateFor(ctx, conn) orelse {
        conn.close(doq_protocol_error, "doq state capacity");
        return;
    };
    spin.lock(&ctx.lock);
    defer ctx.lock.unlock();
    const entry = try state.streams.getOrPut(ctx.allocator, stream_id);
    if (!entry.found_existing) entry.value_ptr.* = .{ .items = &.{}, .capacity = 0 };
    const list = entry.value_ptr;
    if (!streamBudgetAllows(state, list, data.len)) {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq frame too large");
        return;
    }
    try list.appendSlice(ctx.allocator, data);
    state.buffered_bytes += data.len;
    if (!fin) return;

    if (list.items.len < 2) {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq frame too short");
        return;
    }
    const size = std.mem.readInt(u16, list.items[0..2], .big);
    if (@as(usize, size) + 2 != list.items.len or size < 12) {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq frame mismatch");
        return;
    }
    if (std.mem.readInt(u16, list.items[2..4], .big) != 0) {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq id must be zero");
        return;
    }
    const request_len = list.items.len - 2;
    if (!queueAllows(ctx.jobs.items.len, ctx.queued_job_bytes, request_len, max_pending_jobs, max_queued_job_bytes)) {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq queue full");
        return;
    }
    const request = ctx.allocator.dupe(u8, list.items[2..]) catch {
        discardStream(ctx, state, stream_id);
        conn.close(doq_protocol_error, "doq allocation failed");
        return;
    };
    discardStream(ctx, state, stream_id);
    ctx.jobs.append(ctx.allocator, .{
        .conn = conn,
        .state = state,
        .stream_id = stream_id,
        .request = request,
    }) catch {
        ctx.allocator.free(request);
        conn.close(doq_protocol_error, "doq queue full");
        return;
    };
    ctx.queued_job_bytes += request_len;
}

fn onReset(ctx_ptr: ?*anyopaque, conn: *NativeConnection, stream_id: i64, error_code: u64) void {
    _ = error_code;
    const ctx: *SinkCtx = @ptrCast(@alignCast(ctx_ptr.?));
    spin.lock(&ctx.lock);
    defer ctx.lock.unlock();
    const state = ctx.states.get(conn) orelse return;
    discardStream(ctx, state, stream_id);
}

fn onClose(ctx_ptr: ?*anyopaque, conn: *NativeConnection) void {
    const ctx: *SinkCtx = @ptrCast(@alignCast(ctx_ptr.?));
    spin.lock(&ctx.lock);
    defer ctx.lock.unlock();
    if (ctx.states.fetchRemove(conn)) |entry| entry.value.alive.store(false, .release);
}

fn stateFor(ctx: *SinkCtx, conn: *NativeConnection) ?*ConnState {
    spin.lock(&ctx.lock);
    defer ctx.lock.unlock();
    if (ctx.states.get(conn)) |state| return state;
    const state = ctx.allocator.create(ConnState) catch return null;
    state.* = .{};
    ctx.states.put(ctx.allocator, conn, state) catch {
        ctx.allocator.destroy(state);
        return null;
    };
    ctx.state_list.append(ctx.allocator, state) catch {
        _ = ctx.states.remove(conn);
        ctx.allocator.destroy(state);
        return null;
    };
    return state;
}

fn discardStream(ctx: *SinkCtx, state: *ConnState, stream_id: i64) void {
    if (state.streams.fetchRemove(stream_id)) |entry| {
        var list = entry.value;
        state.buffered_bytes -|= list.items.len;
        list.deinit(ctx.allocator);
    }
}

fn sleepShort() void {
    var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
    _ = linux.nanosleep(&ts, null);
}

fn drainTransmit(instance: *Instance, engine: zlcore.quic.facade.QuicEngineV2, slots: *[slot_count]TransmitDatagram) void {
    while (true) {
        const produced = engine.pollTransmit(slots, net.nowNs());
        if (produced == 0) return;
        var sent: u32 = 0;
        for (0..produced) |i| {
            sendDatagram(instance.fd, &slots[i]) catch break;
            sent += 1;
        }
        engine.onTxCommitted(sent);
        if (sent < produced) return;
    }
}

fn remoteFromSockaddr(family: u32, storage: *const linux.sockaddr.storage) RemoteAddr {
    if (family == linux.AF.INET) {
        const in: *const linux.sockaddr.in = @ptrCast(@alignCast(storage));
        return .{
            .ip = std.mem.bigToNative(u32, in.addr),
            .port = std.mem.bigToNative(u16, in.port),
            .family = .ipv4,
        };
    }
    const in6: *const linux.sockaddr.in6 = @ptrCast(@alignCast(storage));
    return .{
        .port = std.mem.bigToNative(u16, in6.port),
        .family = .ipv6,
        .ip6 = in6.addr,
    };
}

fn bindUdp(address: std.Io.net.IpAddress, port: u16) !i32 {
    const family: u32 = switch (address) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    const rc = linux.socket(family, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    var one: i32 = 1;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @ptrCast(&one), @sizeOf(i32));

    var storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    var length: linux.socklen_t = undefined;
    switch (address) {
        .ip4 => |ip| {
            const in: *linux.sockaddr.in = @ptrCast(@alignCast(&storage));
            in.* = .{
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, &ip.bytes, .big)),
            };
            length = @sizeOf(linux.sockaddr.in);
        },
        .ip6 => |ip| {
            const in6: *linux.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            in6.* = .{
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = ip.flow,
                .addr = ip.bytes,
                .scope_id = 0,
            };
            length = @sizeOf(linux.sockaddr.in6);
        },
    }
    if (linux.errno(linux.bind(fd, @ptrCast(&storage), length)) != .SUCCESS) return error.BindFailed;
    return fd;
}

fn sendDatagram(fd: i32, slot: *const TransmitDatagram) !void {
    var storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    var length: linux.socklen_t = undefined;
    switch (slot.dst_addr.family) {
        .ipv4 => {
            const in: *linux.sockaddr.in = @ptrCast(@alignCast(&storage));
            in.* = .{
                .port = std.mem.nativeToBig(u16, slot.dst_addr.port),
                .addr = std.mem.nativeToBig(u32, slot.dst_addr.ip),
            };
            length = @sizeOf(linux.sockaddr.in);
        },
        .ipv6 => {
            const in6: *linux.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            in6.* = .{
                .port = std.mem.nativeToBig(u16, slot.dst_addr.port),
                .flowinfo = 0,
                .addr = slot.dst_addr.ip6,
                .scope_id = 0,
            };
            length = @sizeOf(linux.sockaddr.in6);
        },
    }
    const rc = linux.sendto(fd, slot.data.ptr, slot.len, 0, @ptrCast(&storage), length);
    if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
}

test "quic_server: DoQ stream and queue memory budgets are enforced" {
    const testing = std.testing;
    var state = ConnState{};
    var list: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer list.deinit(testing.allocator);

    try testing.expect(streamBudgetAllows(&state, &list, max_dns));
    state.buffered_bytes = max_conn_buffered - 10;
    try testing.expect(streamBudgetAllows(&state, &list, 10));
    try testing.expect(!streamBudgetAllows(&state, &list, 11));
    state.buffered_bytes = 0;
    try testing.expect(!streamBudgetAllows(&state, &list, max_dns + 1));

    try testing.expect(queueAllows(0, 0, 100, max_pending_jobs, max_queued_job_bytes));
    try testing.expect(!queueAllows(max_pending_jobs, 0, 1, max_pending_jobs, max_queued_job_bytes));
    try testing.expect(!queueAllows(0, max_queued_job_bytes - 10, 11, max_pending_jobs, max_queued_job_bytes));
    try testing.expect(queueAllows(0, max_queued_job_bytes - 10, 10, max_pending_jobs, max_queued_job_bytes));
}
