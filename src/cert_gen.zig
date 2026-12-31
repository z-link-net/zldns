//! zldns 后量子 ML-DSA 证书、证书链与层级生成命令。
const std = @import("std");
const zlcore = @import("zlcore");
const cli = @import("cli.zig");

fn createOutputDir(io: std.Io, directory: []const u8) !void {
    _ = try std.Io.Dir.cwd().createDirPathStatus(io, directory, .fromMode(0o700));
}

fn writePrivateKeyFile(io: std.Io, path: []const u8, data: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    // 已存在的旧文件不会被 createFile 的 mode 收紧，显式 fchmod 保证私钥权限
    try file.setPermissions(io, .fromMode(0o600));
    try file.writeStreamingAll(io, data);
}

fn putTwoDigits(buf: *[13]u8, pos: usize, value: u8) void {
    buf[pos] = '0' + value / 10;
    buf[pos + 1] = '0' + value % 10;
}

fn utcTime(buf: *[13]u8, epoch_secs: u64) void {
    const es = std.time.epoch.EpochSeconds{ .secs = epoch_secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    putTwoDigits(buf, 0, @intCast(yd.year % 100));
    putTwoDigits(buf, 2, md.month.numeric());
    putTwoDigits(buf, 4, @intCast(md.day_index + 1));
    putTwoDigits(buf, 6, ds.getHoursIntoDay());
    putTwoDigits(buf, 8, ds.getMinutesIntoHour());
    putTwoDigits(buf, 10, ds.getSecondsIntoMinute());
    buf[12] = 'Z';
}

pub fn genPqcCert(io: std.Io, allocator: std.mem.Allocator, directory: []const u8, common_name: []const u8, days: u16) !cli.Exit {
    const mldsa_cert = zlcore.quic.mldsa_cert;
    if (common_name.len == 0 or common_name.len > 253 or days == 0 or days > 3650) return error.InvalidArguments;
    for (common_name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '-') return error.InvalidArguments;
    }
    try createOutputDir(io, directory);
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    const now: u64 = @intCast(@max(ts.sec, 0));
    var not_before: [13]u8 = undefined;
    var not_after: [13]u8 = undefined;
    utcTime(&not_before, now);
    utcTime(&not_after, now + @as(u64, days) * 86400);
    const seed = try randomSeed();
    const generated = try mldsa_cert.generate(allocator, seed, common_name, &not_before, &not_after);
    defer allocator.free(generated.cert_der);
    const cert_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", generated.cert_der);
    defer allocator.free(cert_pem);
    const key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &generated.key_seed);
    defer allocator.free(key_pem);
    const cert_path = try std.fmt.allocPrint(allocator, "{s}/cert.pem", .{directory});
    defer allocator.free(cert_path);
    const key_path = try std.fmt.allocPrint(allocator, "{s}/key.pem", .{directory});
    defer allocator.free(key_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = cert_path, .data = cert_pem });
    try writePrivateKeyFile(io, key_path, key_pem);
    try std.Io.File.stdout().writeStreamingAll(io, "PQC_CERT_GENERATED\n");
    return .success;
}

fn randomSeed() ![32]u8 {
    var seed: [32]u8 = undefined;
    var filled: usize = 0;
    while (filled < seed.len) {
        const rc = std.os.linux.getrandom(seed[filled..].ptr, seed.len - filled, 0);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.RandomFailed;
        filled += @intCast(rc);
    }
    return seed;
}

pub fn genPqcChain(io: std.Io, allocator: std.mem.Allocator, directory: []const u8, common_name: []const u8, days: u16) !cli.Exit {
    const mldsa_cert = zlcore.quic.mldsa_cert;
    if (common_name.len == 0 or common_name.len > 250 or days == 0 or days > 3650) return error.InvalidArguments;
    for (common_name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '-') return error.InvalidArguments;
    }
    try createOutputDir(io, directory);
    const ca_common_name = try std.fmt.allocPrint(allocator, "{s}-ca", .{common_name});
    defer allocator.free(ca_common_name);

    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    const now: u64 = @intCast(@max(ts.sec, 0));
    var not_before: [13]u8 = undefined;
    var not_after: [13]u8 = undefined;
    utcTime(&not_before, now);
    utcTime(&not_after, now + @as(u64, days) * 86400);

    const chain = try mldsa_cert.generateChain(
        allocator,
        try randomSeed(),
        try randomSeed(),
        ca_common_name,
        common_name,
        &not_before,
        &not_after,
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);

    const leaf_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const ca_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, ca_pem });
    defer allocator.free(chain_pem);
    const key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &chain.leaf_key_seed);
    defer allocator.free(key_pem);
    const ca_key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &chain.ca_key_seed);
    defer allocator.free(ca_key_pem);

    const leaf_path = try std.fmt.allocPrint(allocator, "{s}/leaf.pem", .{directory});
    defer allocator.free(leaf_path);
    const ca_path = try std.fmt.allocPrint(allocator, "{s}/ca.pem", .{directory});
    defer allocator.free(ca_path);
    const chain_path = try std.fmt.allocPrint(allocator, "{s}/chain.pem", .{directory});
    defer allocator.free(chain_path);
    const key_path = try std.fmt.allocPrint(allocator, "{s}/key.pem", .{directory});
    defer allocator.free(key_path);
    const ca_key_path = try std.fmt.allocPrint(allocator, "{s}/ca-key.pem", .{directory});
    defer allocator.free(ca_key_path);

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = leaf_path, .data = leaf_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = ca_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = chain_path, .data = chain_pem });
    try writePrivateKeyFile(io, key_path, key_pem);
    try writePrivateKeyFile(io, ca_key_path, ca_key_pem);

    var ocsp_produced: [15]u8 = undefined;
    var ocsp_this: [15]u8 = undefined;
    var ocsp_next: [15]u8 = undefined;
    mldsa_cert.generalizedTime(&ocsp_produced, now);
    mldsa_cert.generalizedTime(&ocsp_this, now);
    mldsa_cert.generalizedTime(&ocsp_next, now + @as(u64, @min(days, 7)) * 86400);
    const ocsp = try mldsa_cert.generateOcspForCertificates(
        allocator,
        chain.leaf_cert_der,
        chain.ca_cert_der,
        chain.ca_key_seed,
        &ocsp_produced,
        &ocsp_this,
        &ocsp_next,
    );
    defer allocator.free(ocsp);
    const ocsp_path = try std.fmt.allocPrint(allocator, "{s}/ocsp.der", .{directory});
    defer allocator.free(ocsp_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ocsp_path, .data = ocsp });

    const leaf_parsed = try mldsa_cert.parse(chain.leaf_cert_der);
    const crl = try mldsa_cert.generateCrlForCertificates(allocator, chain.ca_cert_der, chain.ca_key_seed, &ocsp_this, &ocsp_next, &.{});
    defer allocator.free(crl);
    const revoked_crl = try mldsa_cert.generateCrlForCertificates(allocator, chain.ca_cert_der, chain.ca_key_seed, &ocsp_this, &ocsp_next, &.{leaf_parsed.serial});
    defer allocator.free(revoked_crl);
    const crl_path = try std.fmt.allocPrint(allocator, "{s}/crl.der", .{directory});
    defer allocator.free(crl_path);
    const revoked_crl_path = try std.fmt.allocPrint(allocator, "{s}/crl-revoked.der", .{directory});
    defer allocator.free(revoked_crl_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = crl_path, .data = crl });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = revoked_crl_path, .data = revoked_crl });
    try std.Io.File.stdout().writeStreamingAll(io, "PQC_CHAIN_GENERATED\n");
    return .success;
}

pub fn genPqcHierarchy(io: std.Io, allocator: std.mem.Allocator, directory: []const u8, common_name: []const u8, days: u16) !cli.Exit {
    const mldsa_cert = zlcore.quic.mldsa_cert;
    if (common_name.len == 0 or common_name.len > 240 or days == 0 or days > 3650) return error.InvalidArguments;
    for (common_name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '-') return error.InvalidArguments;
    }
    try createOutputDir(io, directory);
    const root_common_name = try std.fmt.allocPrint(allocator, "{s}-root", .{common_name});
    defer allocator.free(root_common_name);
    const intermediate_common_name = try std.fmt.allocPrint(allocator, "{s}-intermediate", .{common_name});
    defer allocator.free(intermediate_common_name);

    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    const now: u64 = @intCast(@max(ts.sec, 0));
    var not_before: [13]u8 = undefined;
    var not_after: [13]u8 = undefined;
    utcTime(&not_before, now);
    utcTime(&not_after, now + @as(u64, days) * 86400);

    const hierarchy = try mldsa_cert.generateHierarchy(
        allocator,
        try randomSeed(),
        try randomSeed(),
        try randomSeed(),
        root_common_name,
        intermediate_common_name,
        common_name,
        &not_before,
        &not_after,
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);

    const leaf_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const intermediate_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.intermediate_cert_der);
    defer allocator.free(intermediate_pem);
    const root_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.root_cert_der);
    defer allocator.free(root_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, intermediate_pem });
    defer allocator.free(chain_pem);
    const fullchain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, intermediate_pem, root_pem });
    defer allocator.free(fullchain_pem);
    const key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &hierarchy.leaf_key_seed);
    defer allocator.free(key_pem);
    const root_key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &hierarchy.root_key_seed);
    defer allocator.free(root_key_pem);
    const intermediate_key_pem = try mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &hierarchy.intermediate_key_seed);
    defer allocator.free(intermediate_key_pem);

    const leaf_path = try std.fmt.allocPrint(allocator, "{s}/leaf.pem", .{directory});
    defer allocator.free(leaf_path);
    const intermediate_path = try std.fmt.allocPrint(allocator, "{s}/intermediate.pem", .{directory});
    defer allocator.free(intermediate_path);
    const root_path = try std.fmt.allocPrint(allocator, "{s}/root.pem", .{directory});
    defer allocator.free(root_path);
    const ca_path = try std.fmt.allocPrint(allocator, "{s}/ca.pem", .{directory});
    defer allocator.free(ca_path);
    const chain_path = try std.fmt.allocPrint(allocator, "{s}/chain.pem", .{directory});
    defer allocator.free(chain_path);
    const fullchain_path = try std.fmt.allocPrint(allocator, "{s}/fullchain.pem", .{directory});
    defer allocator.free(fullchain_path);
    const key_path = try std.fmt.allocPrint(allocator, "{s}/key.pem", .{directory});
    defer allocator.free(key_path);
    const root_key_path = try std.fmt.allocPrint(allocator, "{s}/root-key.pem", .{directory});
    defer allocator.free(root_key_path);
    const intermediate_key_path = try std.fmt.allocPrint(allocator, "{s}/intermediate-key.pem", .{directory});
    defer allocator.free(intermediate_key_path);

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = leaf_path, .data = leaf_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = intermediate_path, .data = intermediate_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = root_path, .data = root_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = root_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = chain_path, .data = chain_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = fullchain_path, .data = fullchain_pem });
    try writePrivateKeyFile(io, key_path, key_pem);
    try writePrivateKeyFile(io, root_key_path, root_key_pem);
    try writePrivateKeyFile(io, intermediate_key_path, intermediate_key_pem);

    var ocsp_produced: [15]u8 = undefined;
    var ocsp_this: [15]u8 = undefined;
    var ocsp_next: [15]u8 = undefined;
    mldsa_cert.generalizedTime(&ocsp_produced, now);
    mldsa_cert.generalizedTime(&ocsp_this, now);
    mldsa_cert.generalizedTime(&ocsp_next, now + @as(u64, @min(days, 7)) * 86400);
    const ocsp = try mldsa_cert.generateOcspForCertificates(
        allocator,
        hierarchy.leaf_cert_der,
        hierarchy.intermediate_cert_der,
        hierarchy.intermediate_key_seed,
        &ocsp_produced,
        &ocsp_this,
        &ocsp_next,
    );
    defer allocator.free(ocsp);
    const ocsp_path = try std.fmt.allocPrint(allocator, "{s}/ocsp.der", .{directory});
    defer allocator.free(ocsp_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ocsp_path, .data = ocsp });

    const leaf_parsed = try mldsa_cert.parse(hierarchy.leaf_cert_der);
    const crl = try mldsa_cert.generateCrlForCertificates(allocator, hierarchy.intermediate_cert_der, hierarchy.intermediate_key_seed, &ocsp_this, &ocsp_next, &.{});
    defer allocator.free(crl);
    const revoked_crl = try mldsa_cert.generateCrlForCertificates(allocator, hierarchy.intermediate_cert_der, hierarchy.intermediate_key_seed, &ocsp_this, &ocsp_next, &.{leaf_parsed.serial});
    defer allocator.free(revoked_crl);
    const crl_path = try std.fmt.allocPrint(allocator, "{s}/crl.der", .{directory});
    defer allocator.free(crl_path);
    const revoked_crl_path = try std.fmt.allocPrint(allocator, "{s}/crl-revoked.der", .{directory});
    defer allocator.free(revoked_crl_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = crl_path, .data = crl });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = revoked_crl_path, .data = revoked_crl });
    try std.Io.File.stdout().writeStreamingAll(io, "PQC_HIERARCHY_GENERATED\n");
    return .success;
}
