//! 加密传输解析器的异步调度与结果收集。
const std = @import("std");
const zlcore = @import("zlcore");
const dns = zlcore.dns.query;
const wire = zlcore.dns.wire;
const config = @import("config.zig");
const cancel_mod = @import("cancel.zig");
const spin = @import("spin.zig");
const client = @import("tls_client.zig");

const Status = enum(u8) { running, succeeded, timed_out, failed };

pub const Resolver = struct {
    query: dns.Query,
    io: std.Io,
    backend: config.Backend,
    upstream: config.Config.Encrypted,
    deadline_ms: u64,
    request: [wire.max_message_len]u8 = undefined,
    request_len: usize = 0,
    response: [4096]u8 = undefined,
    response_len: usize = 0,
    age: u32 = 0,
    limit: u32 = 0,
    detail: ?anyerror = null,
    status: std.atomic.Value(u8) = .init(@intFromEnum(Status.running)),
    fd: i32 = -1,
    fd_lock: std.atomic.Mutex = .unlocked,
    thread: ?std.Thread = null,

    pub fn start(name: []const u8, qtype: dns.QueryType, deadline_ms: u64, backend: config.Backend, upstream: config.Config.Encrypted, io: std.Io) !Resolver {
        var self: Resolver = .{
            .query = try dns.Query.initStream(name, qtype, deadline_ms, 0),
            .io = io,
            .backend = backend,
            .upstream = upstream,
            .deadline_ms = deadline_ms,
        };
        try self.prepareRequest();
        return self;
    }

    fn prepareRequest(self: *Resolver) !void {
        const question = self.query.question[0..self.query.question_len];
        self.request_len = switch (self.query.qtype) {
            .a => try wire.encodeAQuery(&self.request, question, self.query.id),
            .aaaa => try wire.encodeAaaaQuery(&self.request, question, self.query.id),
        };
    }

    pub fn poll(self: *Resolver) !dns.Progress {
        if (self.query.state != .active) return .complete;
        if (self.thread == null) {
            self.thread = std.Thread.spawn(.{}, workerMain, .{self}) catch |err| {
                self.detail = err;
                self.query.state = .failed;
                return .complete;
            };
            return .pending;
        }

        const status: Status = @enumFromInt(self.status.load(.acquire));
        if (status != .running) {
            self.join();
            if (status == .succeeded) {
                const prior_ttl = self.query.min_ttl;
                self.query.min_ttl = std.math.maxInt(u32);
                const progress = self.query.acceptStreamResponse(self.response[0..self.response_len]) catch |err| {
                    self.query.min_ttl = prior_ttl;
                    self.detail = err;
                    self.query.state = .failed;
                    return .complete;
                };
                self.query.min_ttl = @min(prior_ttl, self.query.min_ttl -| self.age, self.limit);
                if (progress == .pending) {
                    try self.prepareRequest();
                    self.response_len = 0;
                    self.age = 0;
                    self.limit = 0;
                    self.status.store(@intFromEnum(Status.running), .release);
                    return .pending;
                }
                return progress;
            }
            self.query.state = if (status == .timed_out) .timed_out else .failed;
            return .complete;
        }

        const now = zlcore.dns.posix.monotonicMillis(self.io);
        if (now >= self.deadline_ms or cancel_mod.requested()) {
            self.shutdown();
            self.join();
            self.query.state = if (cancel_mod.requested()) .cancelled else .timed_out;
            return .complete;
        }
        return .pending;
    }

    pub fn cancel(self: *Resolver) void {
        self.query.cancel();
        self.shutdown();
        self.join();
    }

    pub fn close(self: *Resolver) void {
        self.shutdown();
        self.join();
    }

    fn shutdown(self: *Resolver) void {
        spin.lock(&self.fd_lock);
        defer self.fd_lock.unlock();
        if (self.fd >= 0) _ = std.os.linux.shutdown(self.fd, std.os.linux.SHUT.RDWR);
    }

    fn join(self: *Resolver) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
    }

    fn workerMain(self: *Resolver) void {
        const result = client.exchange(
            self.io,
            self.backend,
            self.upstream,
            self.request[0..self.request_len],
            self.response[0..4096],
            &self.fd,
            &self.fd_lock,
        );
        if (result) |response| {
            self.response_len = response.body.len;
            self.age = response.age;
            self.limit = response.limit;
            self.status.store(@intFromEnum(Status.succeeded), .release);
        } else |err| {
            self.detail = err;
            const status: Status = switch (err) {
                error.Timeout => .timed_out,
                else => .failed,
            };
            self.status.store(@intFromEnum(status), .release);
        }
    }
};
