//! 基于原子互斥量的自旋加锁。
const std = @import("std");

pub fn lock(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch |err| {
        std.log.debug("thread yield failed: {s}", .{@errorName(err)});
    };
}
