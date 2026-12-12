//! zldns 进程信号安装与取消请求触发。
const std = @import("std");
const cancel = @import("cancel.zig");

pub fn installSignals() !void {
    const action: std.c.Sigaction = .{
        .handler = .{ .handler = &onSignal },
        .mask = std.mem.zeroes(std.c.sigset_t),
        .flags = 0,
    };
    if (std.c.sigaction(.INT, &action, null) != 0) return error.SignalSetupFailed;
    if (std.c.sigaction(.TERM, &action, null) != 0) return error.SignalSetupFailed;
}

fn onSignal(_: std.os.linux.SIG) callconv(.c) void {
    cancel.request();
}
