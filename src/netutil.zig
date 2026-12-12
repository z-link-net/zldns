//! 套接字超时等待与带期限读写的工具函数。
const std = @import("std");
const linux = std.os.linux;

pub fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(linux.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

pub fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(linux.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

pub fn remaining(deadline_ms: u64) u32 {
    const now = nowMs();
    if (now >= deadline_ms) return 0;
    return @intCast(@min(deadline_ms - now, 60000));
}

pub fn waitReadable(fd: i32, timeout_ms: u32) !void {
    if (timeout_ms == 0) return error.Timeout;
    var fds = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&fds, 1, @intCast(timeout_ms));
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .INTR => return error.Timeout,
        else => return error.SocketReadFailed,
    }
    if (rc == 0) return error.Timeout;
    if (fds[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0) return error.EndOfStream;
    return;
}

pub fn waitWritable(fd: i32, timeout_ms: u32) !void {
    if (timeout_ms == 0) return error.Timeout;
    var fds = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
    const rc = linux.poll(&fds, 1, @intCast(timeout_ms));
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .INTR => return error.Timeout,
        else => return error.SocketWriteFailed,
    }
    if (rc == 0) return error.Timeout;
    if (fds[0].revents & (linux.POLL.ERR | linux.POLL.NVAL) != 0) return error.SocketWriteFailed;
    return;
}

pub fn readExact(fd: i32, dest: []u8, timeout_ms: u32) !void {
    var offset: usize = 0;
    while (offset < dest.len) {
        try waitReadable(fd, timeout_ms);
        const rc = linux.read(fd, dest[offset..].ptr, dest.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.EndOfStream;
                offset += n;
            },
            .INTR => continue,
            else => return error.SocketReadFailed,
        }
    }
}

pub fn writeAll(fd: i32, data: []const u8, timeout_ms: u32) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        try waitWritable(fd, timeout_ms);
        const rc = linux.write(fd, data[offset..].ptr, data.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.EndOfStream;
                offset += n;
            },
            .INTR => continue,
            else => return error.SocketWriteFailed,
        }
    }
}
