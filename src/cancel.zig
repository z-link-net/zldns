//! 全局中断信号的设置与查询。
const std = @import("std");

pub var interrupted = std.atomic.Value(bool).init(false);

pub fn request() void {
    interrupted.store(true, .release);
}

pub fn requested() bool {
    return interrupted.load(.acquire);
}
