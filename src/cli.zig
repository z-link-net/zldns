//! zldns 命令行用法、参数解析与退出码定义。
const std = @import("std");
const config = @import("config.zig");
const Backend = config.Backend;
const RecordType = config.RecordType;

pub const usage =
    \\Usage: zldns query <name> [--config FILE] [--backend posix|zlstack|both|https|tls|quic]
    \\                   [--type A|AAAA|both] [--timeout-ms 1..60000] [--diagnostics]
    \\       zldns serve --config FILE
    \\       zldns gen-pqc-cert <dir> [common-name] [days]
    \\       zldns gen-pqc-chain <dir> [common-name] [days]
    \\       zldns gen-pqc-hierarchy <dir> [common-name] [days]
    \\       zldns --help
    \\
;

pub const Options = struct {
    name: []const u8,
    config_path: ?[]const u8 = null,
    backend: ?Backend = null,
    record_type: ?RecordType = null,
    timeout_ms: ?u32 = null,
    diagnostics: bool = false,

    pub fn apply(self: Options, file: config.Config) config.Config {
        var result = file;
        result.backend = self.backend orelse result.backend;
        result.record_type = self.record_type orelse result.record_type;
        result.timeout_ms = self.timeout_ms orelse result.timeout_ms;
        result.diagnostics = self.diagnostics or result.diagnostics;
        return result;
    }
};

pub const Exit = enum(u8) {
    success = 0,
    usage_error = 2,
    no_answer = 3,
    timed_out = 4,
    failed = 5,
    cancelled = 130,

    pub fn combine(a: Exit, b: Exit) Exit {
        for ([_]Exit{ .cancelled, .failed, .timed_out, .no_answer }) |status| {
            if (a == status or b == status) return status;
        }
        return .success;
    }
};

pub fn parseOptions(args: []const []const u8) !Options {
    if (args.len < 2 or !std.mem.eql(u8, args[0], "query") or
        args[1].len == 0 or args[1][0] == '-') return error.InvalidArguments;

    var options: Options = .{ .name = args[1] };
    var index: usize = 2;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--diagnostics")) {
            options.diagnostics = true;
            continue;
        }
        index += 1;
        if (index == args.len) return error.InvalidArguments;
        const value = args[index];
        if (std.mem.eql(u8, arg, "--type")) {
            if (std.ascii.eqlIgnoreCase(value, "A")) {
                options.record_type = .a;
            } else if (std.ascii.eqlIgnoreCase(value, "AAAA")) {
                options.record_type = .aaaa;
            } else if (std.ascii.eqlIgnoreCase(value, "both")) {
                options.record_type = .both;
            } else return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            const timeout = try std.fmt.parseUnsigned(u32, value, 10);
            if (timeout == 0 or timeout > 60000) return error.InvalidArguments;
            options.timeout_ms = timeout;
        } else if (std.mem.eql(u8, arg, "--backend")) {
            options.backend = std.meta.stringToEnum(Backend, value) orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--config")) {
            if (options.config_path != null or value.len == 0) return error.InvalidArguments;
            options.config_path = value;
        } else return error.InvalidArguments;
    }
    return options;
}

test "cli: command line overrides the file and defaults preserve zlstack" {
    const options = try parseOptions(&.{ "query", "example.test", "--config", "dns.toml", "--backend", "both", "--type", "AAAA", "--timeout-ms", "250", "--diagnostics" });
    const merged = options.apply(.{ .backend = .posix, .timeout_ms = 8000 });
    try std.testing.expectEqualStrings("dns.toml", options.config_path.?);
    try std.testing.expectEqual(Backend.both, merged.backend);
    try std.testing.expectEqual(RecordType.aaaa, merged.record_type);
    try std.testing.expectEqual(@as(u32, 250), merged.timeout_ms);
    try std.testing.expect(merged.diagnostics);

    const defaults = (try parseOptions(&.{ "query", "example.test" })).apply(.{});
    try std.testing.expectEqual(Backend.zlstack, defaults.backend);
    try std.testing.expectEqual(RecordType.a, defaults.record_type);
}

test "cli: missing values and invalid options fail" {
    const invalid = [_][]const []const u8{
        &.{},
        &.{ "query", "example.test", "--config" },
        &.{ "query", "example.test", "--backend", "other" },
        &.{ "query", "example.test", "--type", "MX" },
        &.{ "query", "example.test", "--timeout-ms", "0" },
        &.{ "query", "example.test", "--timeout-ms", "60001" },
    };
    for (invalid) |args| try std.testing.expectError(error.InvalidArguments, parseOptions(args));
}

test "cli: both reports a failing backend even when the other succeeds" {
    try std.testing.expectEqual(Exit.failed, Exit.combine(.success, .failed));
    try std.testing.expectEqual(Exit.timed_out, Exit.combine(.success, .timed_out));
    try std.testing.expectEqual(Exit.cancelled, Exit.combine(.failed, .cancelled));
}

test "cli: both families produce two distinct queries" {
    const opts = try parseOptions(&.{ "query", "example.test", "--type", "both" });
    const cfg = opts.apply(.{});
    const dns = @import("zlcore").dns.query;
    try std.testing.expectEqualSlices(dns.QueryType, &.{ .a, .aaaa }, cfg.record_type.queries());
}
