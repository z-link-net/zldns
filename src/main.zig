//! zldns 命令行入口：分派查询、服务与证书生成流程。
const std = @import("std");
const config = @import("config.zig");
const cli = @import("cli.zig");
const cert_gen = @import("cert_gen.zig");
const query_cmd = @import("query_cmd.zig");
const server_cmd = @import("server_cmd.zig");
const signals = @import("signals.zig");

pub const std_options: std.Options = .{ .log_level = .warn };

pub fn main(init: std.process.Init) u8 {
    return @intFromEnum(run(init) catch |err| {
        std.log.err("zldns: {s}", .{@errorName(err)});
        return @intFromEnum(cli.Exit.failed);
    });
}

fn run(init: std.process.Init) !cli.Exit {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    const io = init.io;
    var stdout_buffer: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &stdout_buffer);
    var stderr = std.Io.File.stderr().writer(io, &.{});
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) {
        try stdout.interface.writeAll(cli.usage);
        try stdout.interface.flush();
        return .success;
    }
    if (args.len >= 3 and args.len <= 5 and std.mem.eql(u8, args[1], "gen-pqc-cert")) {
        const common_name = if (args.len >= 4) args[3] else "localhost";
        const days = if (args.len >= 5) std.fmt.parseUnsigned(u16, args[4], 10) catch return error.InvalidArguments else 365;
        return cert_gen.genPqcCert(io, allocator, args[2], common_name, days);
    }
    if (args.len >= 3 and args.len <= 5 and std.mem.eql(u8, args[1], "gen-pqc-chain")) {
        const common_name = if (args.len >= 4) args[3] else "localhost";
        const days = if (args.len >= 5) std.fmt.parseUnsigned(u16, args[4], 10) catch return error.InvalidArguments else 365;
        return cert_gen.genPqcChain(io, allocator, args[2], common_name, days);
    }
    if (args.len >= 3 and args.len <= 5 and std.mem.eql(u8, args[1], "gen-pqc-hierarchy")) {
        const common_name = if (args.len >= 4) args[3] else "localhost";
        const days = if (args.len >= 5) std.fmt.parseUnsigned(u16, args[4], 10) catch return error.InvalidArguments else 365;
        return cert_gen.genPqcHierarchy(io, allocator, args[2], common_name, days);
    }
    if (args.len > 1 and std.mem.eql(u8, args[1], "serve")) {
        return server_cmd.runServer(args[2..], io, allocator, &stderr.interface);
    }
    const options = cli.parseOptions(args[1..]) catch {
        try stderr.interface.writeAll(cli.usage);
        return .usage_error;
    };

    const parsed = if (options.config_path) |path| blk: {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch |err| {
            try stderr.interface.print("config={s} status={s}\n", .{ path, @errorName(err) });
            return .usage_error;
        };
        break :blk config.parse(allocator, bytes) catch |err| {
            try stderr.interface.print("config={s} status={s}\n", .{ path, @errorName(err) });
            return .usage_error;
        };
    } else null;
    defer if (parsed) |file| file.deinit();

    const settings = options.apply(if (parsed) |file| file.value else .{});
    settings.validate() catch |err| {
        try stderr.interface.print("config status={s}\n", .{@errorName(err)});
        return .usage_error;
    };

    try signals.installSignals();
    const result = try query_cmd.resolve(options.name, settings, allocator, io, &stdout.interface, &stderr.interface);
    try stdout.interface.flush();
    return result;
}

test {
    _ = @import("cli.zig");
    _ = @import("config.zig");
    _ = @import("cache.zig");
    _ = @import("http1.zig");
    _ = @import("forward.zig");
}
