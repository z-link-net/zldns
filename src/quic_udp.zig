//! DoQ 服务端 UDP 套接字辅助：sockaddr 转换、绑定与发送。
// 从 quic_server.zig 拆出（2026-12-20）：套接字 I/O 与连接/队列状态机分离。
const std = @import("std");
const zlcore = @import("zlcore");
const linux = std.os.linux;

const zlquic = zlcore.quic.zlquic;
const TransmitDatagram = zlquic.engine.trait.TransmitDatagram;
const RemoteAddr = zlquic.engine.trait.RemoteAddr;

pub fn remoteFromSockaddr(family: u32, storage: *const linux.sockaddr.storage) RemoteAddr {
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

pub fn bindUdp(address: std.Io.net.IpAddress, port: u16) !i32 {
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

pub fn sendDatagram(fd: i32, slot: *const TransmitDatagram) !void {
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
