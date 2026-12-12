//! zldns 服务模式启动：读取配置、校验并运行 DNS 服务。
const std = @import("std");
const config = @import("config.zig");
const server_mod = @import("server.zig");
const cli = @import("cli.zig");
const signals = @import("signals.zig");

pub fn runServer(args: []const []const u8, io: std.Io, allocator: std.mem.Allocator, err_out: *std.Io.Writer) !cli.Exit {
    if (args.len != 2 or !std.mem.eql(u8, args[0], "--config")) {
        try err_out.writeAll(cli.usage);
        return .usage_error;
    }
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, args[1], allocator, .limited(64 * 1024)) catch |err| {
        try err_out.print("config={s} status={s}\n", .{ args[1], @errorName(err) });
        return .usage_error;
    };
    const parsed = config.parse(allocator, bytes) catch |err| {
        try err_out.print("config={s} status={s}\n", .{ args[1], @errorName(err) });
        return .usage_error;
    };
    defer parsed.deinit();
    const server = parsed.value.server;
    server.validate() catch |err| {
        try err_out.print("server config status={s}\n", .{@errorName(err)});
        return .usage_error;
    };
    try signals.installSignals();
    server_mod.run(io, allocator, server) catch |err| {
        try err_out.print("server status={s}\n", .{@errorName(err)});
        return .failed;
    };
    return .success;
}
