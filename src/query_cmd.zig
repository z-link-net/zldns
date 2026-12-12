//! zldns 查询编排：后端选择、缓存、并发查询与结果输出。
const std = @import("std");
const zlcore = @import("zlcore");
const config = @import("config.zig");
const cancel = @import("cancel.zig");
const cache_mod = @import("cache.zig");
const encrypted = @import("encrypted.zig");
const cli = @import("cli.zig");
const Config = config.Config;
const Backend = config.Backend;
const dns = zlcore.dns.query;
const posix = zlcore.dns.posix;
const zlstack = zlcore.backends.zlstack;
const net = std.Io.net;

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;

const Outcome = struct {
    state: dns.State = .failed,
    stage: ?[]const u8 = null,
    detail: ?anyerror = null,
    udp_transmissions: usize = 0,
    cache_hit: bool = false,
    result: dns.Result = .{},
    result6: dns.Result6 = .{},

    fn failure(stage: []const u8, err: anyerror) Outcome {
        const status: dns.State = if (cancel.requested()) .cancelled else if (isTimeout(err)) .timed_out else .failed;
        return .{ .state = status, .stage = stage, .detail = err };
    }

    fn exit(self: Outcome) cli.Exit {
        return switch (self.state) {
            .succeeded => .success,
            .name_not_found, .no_data => .no_answer,
            .timed_out => .timed_out,
            .cancelled => .cancelled,
            .active, .truncated, .server_failure, .failed => .failed,
        };
    }
};

pub fn resolve(name: []const u8, cfg: Config, allocator: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, err_out: *std.Io.Writer) !cli.Exit {
    if (cancel.requested()) {
        try err_out.writeAll("status=cancelled\n");
        return .cancelled;
    }
    if (net.IpAddress.parse(name, 0)) |literal| {
        return writeLiteral(literal, cfg, out, err_out);
    } else |_| {}

    var server_storage: [dns.max_upstreams]dns.Server = undefined;
    const servers = if (cfg.backend == .posix or cfg.backend == .both) blk: {
        const entries = cfg.posix.parseServers(&server_storage) catch |err| {
            try err_out.print("provider=posix config status={s}\n", .{@errorName(err)});
            return .usage_error;
        };
        if (entries.len == 0) {
            try err_out.writeAll("provider=posix config status=MissingServers\n");
            return .usage_error;
        }
        break :blk entries;
    } else &.{};

    if (cfg.backend == .zlstack or cfg.backend == .both) {
        if (cfg.zlstack.ipc_path) |path| {
            const terminated = try allocator.dupeZ(u8, path);
            if (setenv(zlstack.ipc_client.ipc_path_env, terminated, 1) != 0) return error.IpcPathSetupFailed;
        }
    }

    const cache = if (cfg.cache.directory != null) cache_mod.Cache.open(io, cfg.cache) catch |err| {
        try err_out.print("cache status={s}\n", .{@errorName(err)});
        return .usage_error;
    } else null;
    defer if (cache) |store| store.close();

    const input: QueryInput = .{
        .name = name,
        .cfg = cfg,
        .servers = servers,
        .io = io,
        .deadline_ms = posix.monotonicMillis(io) +| cfg.timeout_ms,
        .cache = cache,
    };
    return switch (cfg.backend) {
        .posix => reportBackend(runBackend(.posix, input), .posix, cfg, out, err_out),
        .zlstack => reportBackend(runBackend(.zlstack, input), .zlstack, cfg, out, err_out),
        .https => reportBackend(runBackend(.https, input), .https, cfg, out, err_out),
        .tls => reportBackend(runBackend(.tls, input), .tls, cfg, out, err_out),
        .quic => reportBackend(runBackend(.quic, input), .quic, cfg, out, err_out),
        .both => blk: {
            var user_outcome: BackendOutcome = undefined;
            const worker = try std.Thread.spawn(.{}, runZlstackWorker, .{ input, &user_outcome });
            const kernel_outcome = runBackend(.posix, input);
            worker.join();
            const kernel_exit = try reportBackend(kernel_outcome, .posix, cfg, out, err_out);
            const user_exit = try reportBackend(user_outcome, .zlstack, cfg, out, err_out);
            break :blk kernel_exit.combine(user_exit);
        },
    };
}

fn writeLiteral(literal: net.IpAddress, cfg: Config, out: *std.Io.Writer, err_out: *std.Io.Writer) !cli.Exit {
    const matches = switch (literal) {
        .ip4 => cfg.record_type != .aaaa,
        .ip6 => cfg.record_type != .a,
    };
    if (!matches) {
        try err_out.writeAll("status=no_data source=literal\n");
        return .no_answer;
    }
    switch (literal) {
        .ip4 => |ip| try writeIpv4(out, ip.bytes),
        .ip6 => |ip| try writeIpv6(out, ip.bytes),
    }
    if (cfg.diagnostics) try err_out.writeAll("status=succeeded source=literal\n");
    return .success;
}

const QueryInput = struct {
    name: []const u8,
    cfg: Config,
    servers: []const dns.Server,
    io: std.Io,
    deadline_ms: u64,
    cache: ?cache_mod.Cache,
};

const BackendOutcome = [2]Outcome;

fn runBackend(comptime provider: Backend, input: QueryInput) BackendOutcome {
    const Resolver = switch (provider) {
        .posix => posix.Resolver,
        .zlstack => zlstack.dns_client.Resolver,
        .https, .tls, .quic => encrypted.Resolver,
        .both => @compileError("runBackend requires one transport"),
    };
    defer if (provider == .zlstack) zlstack.ipc_client.closeIpcConnectionGracefully();
    const qtypes = input.cfg.record_type.queries();
    var resolvers = [2]?Resolver{ null, null };
    var results: BackendOutcome = .{ .{}, .{} };

    const profile = if (input.cache != null) cacheProfile(provider, input) catch null else null;
    var keys = [2]?cache_mod.Key{ null, null };
    for (resolvers[0..qtypes.len], qtypes, results[0..qtypes.len], keys[0..qtypes.len]) |*resolver, qtype, *outcome, *key| {
        if (cancel.requested()) {
            outcome.* = .{ .state = .cancelled };
            continue;
        }
        if (posix.monotonicMillis(input.io) >= input.deadline_ms) {
            outcome.* = .{ .state = .timed_out };
            continue;
        }
        if (profile) |profile_key| {
            const store = input.cache.?;
            key.* = store.key(profile_key, input.name, qtype);
            if (key.*) |cache_key| {
                if (store.get(cache_key, qtype)) |answer| {
                    outcome.* = .{ .state = .succeeded, .result = answer.a, .result6 = answer.aaaa, .cache_hit = true };
                    continue;
                }
            }
        }
        resolver.* = (if (provider == .posix)
            Resolver.start(input.name, qtype, .{
                .servers = input.servers,
                .timeout_ms = input.cfg.posix.timeout_ms,
                .attempts_per_server = input.cfg.posix.attempts,
                .deadline_ms = input.deadline_ms,
            }, input.io)
        else if (provider == .zlstack)
            Resolver.startUntil(input.name, qtype, input.deadline_ms)
        else
            Resolver.start(input.name, qtype, input.deadline_ms, provider, input.cfg.encrypted, input.io)) catch |err| {
            outcome.* = .failure("start", err);
            continue;
        };
    }

    while (true) {
        var pending = false;
        for (&resolvers, &results, &keys) |*slot, *outcome, key| {
            if (slot.*) |*resolver| {
                if (cancel.requested()) resolver.cancel();
                const progress = resolver.poll() catch |err| {
                    outcome.* = finish(slot, .failure("poll", err));
                    continue;
                };
                if (progress == .pending) {
                    pending = true;
                    continue;
                }
                const ttl = resolver.query.min_ttl;
                const qtype = resolver.query.qtype;
                // 加密传输把握手/记录层错误保存在 resolver.detail；传给诊断输出。
                const exchange_detail: ?anyerror = if (@hasField(@TypeOf(resolver.*), "detail")) resolver.detail else null;
                outcome.* = finish(slot, .{
                    .state = resolver.query.state,
                    .stage = if (exchange_detail != null) "exchange" else null,
                    .detail = exchange_detail,
                    .udp_transmissions = resolver.query.total_transmissions,
                    .result = resolver.query.result,
                    .result6 = resolver.query.result6,
                });
                if (outcome.state == .succeeded) {
                    if (key) |cache_key| {
                        // 计入跟随别名所耗时间，避免较早的 TTL 被延长。
                        const elapsed = posix.monotonicMillis(input.io) -| (input.deadline_ms -| input.cfg.timeout_ms);
                        const ttl_ms = @as(u64, ttl) * 1000 -| elapsed;
                        input.cache.?.put(cache_key, qtype, .{ .a = outcome.result, .aaaa = outcome.result6 }, ttl_ms) catch |err| {
                            std.log.warn("cache write failed: {s}", .{@errorName(err)});
                        };
                    }
                }
            }
        }
        if (!pending) break;
        input.io.sleep(.fromMilliseconds(1), .awake) catch |err| {
            for (&resolvers, &results) |*slot, *outcome| {
                if (slot.* != null) outcome.* = finish(slot, .failure("poll", err));
            }
            break;
        };
    }
    return results;
}

fn cacheProfile(comptime provider: Backend, input: QueryInput) !cache_mod.Key {
    var hash = cache_mod.Hash.init(.{});
    cache_mod.hashField(&hash, @tagName(provider));
    if (provider == .posix) {
        for (input.cfg.posix.servers) |server| cache_mod.hashField(&hash, server);
    } else if (provider == .zlstack) {
        const path = if (std.c.getenv(zlstack.ipc_client.ipc_path_env)) |value| std.mem.span(value) else zlstack.ipc_client.defaultIpcPath();
        cache_mod.hashField(&hash, path);
        const stat = try std.Io.Dir.cwd().statFile(input.io, path, .{});
        cache_mod.hashField(&hash, std.mem.asBytes(&stat.inode));
        cache_mod.hashField(&hash, std.mem.asBytes(&stat.ctime.nanoseconds));
        try zlstack.ipc_client.initRuntimeWithRegistrationDeadline(input.deadline_ms);
        const upstream = try zlstack.ipc_client.getDnsConfig();
        cache_mod.hashField(&hash, std.mem.asBytes(&upstream));
    } else {
        const upstream = input.cfg.encrypted;
        cache_mod.hashField(&hash, upstream.address);
        cache_mod.hashField(&hash, upstream.server_name);
        cache_mod.hashField(&hash, upstream.path);
        const port = upstream.getPort(provider);
        cache_mod.hashField(&hash, std.mem.asBytes(&port));
        if (upstream.ca_file) |path| {
            const bytes = try std.Io.Dir.cwd().readFileAlloc(input.io, path, std.heap.page_allocator, .limited(1024 * 1024));
            defer std.heap.page_allocator.free(bytes);
            cache_mod.hashField(&hash, bytes);
        }
    }
    return hash.finalResult();
}

fn finish(slot: anytype, outcome: Outcome) Outcome {
    const resolver = &slot.*.?;
    defer slot.* = null;
    if (@TypeOf(resolver.*) == zlstack.dns_client.Resolver) {
        resolver.close() catch |err| return .failure("close", err);
    } else {
        resolver.close();
    }
    return outcome;
}

fn runZlstackWorker(input: QueryInput, out: *BackendOutcome) void {
    out.* = runBackend(.zlstack, input);
}

fn reportBackend(outcomes: BackendOutcome, provider: Backend, cfg: Config, out: *std.Io.Writer, err_out: *std.Io.Writer) !cli.Exit {
    const qtypes = cfg.record_type.queries();
    var status: cli.Exit = .success;
    for (qtypes, outcomes[0..qtypes.len]) |qtype, outcome| {
        status = status.combine(try report(outcome, provider, qtype, cfg, out, err_out));
    }
    if (qtypes.len == 2 and status == .no_answer) {
        const a = outcomes[0].state;
        const aaaa = outcomes[1].state;
        if ((a == .succeeded and aaaa == .no_data) or (a == .no_data and aaaa == .succeeded)) return .success;
    }
    return status;
}

fn report(outcome: Outcome, provider: Backend, qtype: dns.QueryType, cfg: Config, out: *std.Io.Writer, err_out: *std.Io.Writer) !cli.Exit {
    if (cfg.diagnostics or outcome.state != .succeeded) {
        try err_out.print("provider={s} type={s} status={s} udp_transmissions={d}", .{
            @tagName(provider),
            if (qtype == .a) "A" else "AAAA",
            @tagName(outcome.state),
            outcome.udp_transmissions,
        });
        if (outcome.cache_hit) try err_out.writeAll(" cache=hit");
        if (outcome.detail) |err| try err_out.print(" stage={s} error={s}", .{ outcome.stage.?, @errorName(err) });
        try err_out.writeByte('\n');
    }
    if (outcome.state != .succeeded) return outcome.exit();
    switch (qtype) {
        .a => for (outcome.result.addresses[0..outcome.result.count]) |ip| {
            if (cfg.backend == .both) try out.print("{s} ", .{@tagName(provider)});
            try writeIpv4(out, ip);
        },
        .aaaa => for (outcome.result6.addresses[0..outcome.result6.count]) |ip| {
            if (cfg.backend == .both) try out.print("{s} ", .{@tagName(provider)});
            try writeIpv6(out, ip);
        },
    }
    return .success;
}

fn writeIpv4(out: *std.Io.Writer, ip: [4]u8) !void {
    try out.print("{d}.{d}.{d}.{d}\n", .{ ip[0], ip[1], ip[2], ip[3] });
}

fn isTimeout(err: anyerror) bool {
    return err == error.Timeout or err == error.TimedOut or err == error.IpcTimeout;
}

fn writeIpv6(out: *std.Io.Writer, ip: [16]u8) !void {
    try out.print("{f}\n", .{net.Ip6Address.Unresolved{ .bytes = ip, .interface_name = null }});
}
