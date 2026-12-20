//! 向 UDP 上游转发 DNS 查询并构造应答。
const std = @import("std");
const linux = std.os.linux;
const net = @import("net_util.zig");

const max_dns = 65535;

const Addr = struct {
    storage: linux.sockaddr.storage,
    len: linux.socklen_t,
};

pub fn forward(upstream: std.Io.net.IpAddress, timeout_ms: u32, request: []const u8, out: []u8) ![]const u8 {
    if (request.len < 12 or request.len > max_dns) return error.InvalidDns;
    const allocator = std.heap.page_allocator;
    const packet = try allocator.dupe(u8, request);
    defer allocator.free(packet);
    var id: [2]u8 = undefined;
    const got = linux.getrandom(&id, id.len, 0);
    if (linux.errno(got) != .SUCCESS or got != id.len) return error.RandomFailed;
    @memcpy(packet[0..2], &id);
    const upstream_id = std.mem.readInt(u16, packet[0..2], .big);
    const original_id = std.mem.readInt(u16, request[0..2], .big);
    const deadline = net.nowMs() + timeout_ms;

    if (udp(upstream, packet, upstream_id, deadline, out)) |response| {
        std.mem.writeInt(u16, response[0..2], original_id, .big);
        return response;
    } else |err| switch (err) {
        error.Truncated => {},
        else => return error.UpstreamFailed,
    }

    const response = try tcp(upstream, packet, deadline, out);
    std.mem.writeInt(u16, response[0..2], original_id, .big);
    return response;
}

fn udp(upstream: std.Io.net.IpAddress, packet: []const u8, expected_id: u16, deadline: u64, out: []u8) ![]u8 {
    const fd = try openSocket(familyOf(upstream), linux.SOCK.DGRAM);
    defer _ = linux.close(fd);
    const address = toSockaddr(upstream);
    if (linux.errno(linux.connect(fd, @ptrCast(&address.storage), address.len)) != .SUCCESS)
        return error.ConnectFailed;
    const sent = linux.sendto(fd, packet.ptr, packet.len, 0, null, 0);
    if (linux.errno(sent) != .SUCCESS) return error.SendFailed;

    while (true) {
        try net.waitReadable(fd, net.remaining(deadline));
        const rc = linux.recvfrom(fd, out.ptr, out.len, 0, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReceiveFailed,
        }
        const n: usize = @intCast(rc);
        if (!matches(out[0..n], expected_id, packet)) continue;
        if (out[2] & 0x02 != 0) return error.Truncated;
        return out[0..n];
    }
}

fn tcp(upstream: std.Io.net.IpAddress, packet: []const u8, deadline: u64, out: []u8) ![]u8 {
    const fd = try openSocket(familyOf(upstream), linux.SOCK.STREAM);
    defer _ = linux.close(fd);
    const address = toSockaddr(upstream);
    connect(fd, &address, net.remaining(deadline)) catch return error.ConnectFailed;

    const allocator = std.heap.page_allocator;
    const framed = try allocator.alloc(u8, packet.len + 2);
    defer allocator.free(framed);
    std.mem.writeInt(u16, framed[0..2], @intCast(packet.len), .big);
    @memcpy(framed[2..], packet);
    try net.writeAll(fd, framed, net.remaining(deadline));

    var length: [2]u8 = undefined;
    try net.readExact(fd, &length, net.remaining(deadline));
    const size = std.mem.readInt(u16, &length, .big);
    if (size < 12 or size > out.len) return error.InvalidDns;
    try net.readExact(fd, out[0..size], net.remaining(deadline));
    if (!matches(out[0..size], readIntId(packet), packet)) return error.InvalidDns;
    if (out[2] & 0x02 != 0) return error.InvalidDns;
    return out[0..size];
}

fn readIntId(packet: []const u8) u16 {
    return std.mem.readInt(u16, packet[0..2], .big);
}

fn matches(response: []const u8, expected_id: u16, request: []const u8) bool {
    if (response.len < 12) return false;
    if (std.mem.readInt(u16, response[0..2], .big) != expected_id) return false;
    const want_end = questionEnd(request) orelse return false;
    const got_end = questionEnd(response) orelse return false;
    if (got_end != want_end) return false;
    return std.mem.eql(u8, response[12..got_end], request[12..want_end]);
}

fn connect(fd: i32, address: *const Addr, timeout_ms: u32) !void {
    const rc = linux.connect(fd, @ptrCast(&address.storage), address.len);
    switch (linux.errno(rc)) {
        .SUCCESS => return,
        .INPROGRESS, .AGAIN => {},
        .INTR => return error.ConnectFailed,
        else => return error.ConnectFailed,
    }
    try net.waitWritable(fd, timeout_ms);
    var code: i32 = 0;
    var length: linux.socklen_t = @sizeOf(i32);
    const opt = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&code), &length);
    if (linux.errno(opt) != .SUCCESS or code != 0) return error.ConnectFailed;
}

fn openSocket(family: u32, mode: u32) !i32 {
    const rc = linux.socket(family, mode | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    return @intCast(rc);
}

fn familyOf(address: std.Io.net.IpAddress) u32 {
    return switch (address) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
}

fn toSockaddr(address: std.Io.net.IpAddress) Addr {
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

pub fn questionEnd(packet: []const u8) ?usize {
    if (packet.len < 12) return null;
    var pos: usize = 12;
    while (pos < packet.len) {
        const size = packet[pos];
        pos += 1;
        if (size == 0) {
            if (pos + 4 > packet.len) return null;
            return pos + 4;
        }
        if (size > 63 or size > packet.len - pos) return null;
        pos += size;
    }
    return null;
}

pub fn servfail(query: []const u8, out: []u8) ![]const u8 {
    const end = questionEnd(query) orelse return error.InvalidDns;
    if (end > out.len) return error.NoSpaceLeft;
    const flags = std.mem.readInt(u16, query[2..4], .big);
    const response_flags: u16 = 0x8082 | (flags & 0x0110);
    @memcpy(out[0..2], query[0..2]);
    std.mem.writeInt(u16, out[2..4], response_flags, .big);
    std.mem.writeInt(u16, out[4..6], 1, .big);
    std.mem.writeInt(u16, out[6..8], 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);
    @memcpy(out[12..end], query[12..end]);
    return out[0..end];
}

test "forward: questionEnd locates a multi-label question" {
    const query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01 };
    try std.testing.expectEqual(@as(?usize, query.len), questionEnd(&query));
}

test "forward: questionEnd rejects truncated and compressed questions" {
    const header_only = [_]u8{0} ** 12;
    try std.testing.expectEqual(@as(?usize, null), questionEnd(&header_only));

    var oversized = [_]u8{0} ** 20;
    oversized[12] = 64;
    try std.testing.expectEqual(@as(?usize, null), questionEnd(&oversized));

    var pointer = [_]u8{0} ** 20;
    pointer[12] = 0xC0;
    try std.testing.expectEqual(@as(?usize, null), questionEnd(&pointer));
}

test "forward: servfail preserves the ID and question and sets RCODE=2" {
    const query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01 };
    var out: [64]u8 = undefined;
    const response = try servfail(&query, &out);
    try std.testing.expectEqual(@as(usize, query.len), response.len);
    try std.testing.expectEqualSlices(u8, query[0..2], response[0..2]);
    try std.testing.expectEqual(@as(u16, 0x8182), std.mem.readInt(u16, response[2..4], .big));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, response[4..6], .big));
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, response[6..8], .big));
    try std.testing.expectEqualSlices(u8, query[12..], response[12..]);
}
