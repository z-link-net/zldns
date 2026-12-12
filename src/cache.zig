//! DNS 应答的固定槽位缓存。
const std = @import("std");
const dns = @import("zlcore").dns.query;
const Config = @import("config.zig").Config;
const linux = std.os.linux;

pub const Hash = std.crypto.hash.sha2.Sha256;
pub const Key = [Hash.digest_length]u8;
const entry_header = Hash.digest_length + 8 + 1 + 1;
const entry_size = entry_header + dns.max_addresses * 16;

pub const Answer = struct {
    a: dns.Result = .{},
    aaaa: dns.Result6 = .{},
};

pub const Cache = struct {
    io: std.Io,
    dir: std.Io.Dir,
    cfg: Config.Cache,
    boot_id: [37]u8,

    pub fn open(io: std.Io, cfg: Config.Cache) !Cache {
        const dir = try std.Io.Dir.cwd().createDirPathOpen(io, cfg.directory.?, .{
            .permissions = .fromMode(0o700),
            .open_options = .{ .follow_symlinks = false },
        });
        errdefer dir.close(io);
        var stat: linux.Statx = undefined;
        const rc = linux.statx(dir.handle, "", linux.AT.EMPTY_PATH, .{ .MODE = true, .UID = true }, &stat);
        if (linux.errno(rc) != .SUCCESS or !stat.mask.MODE or !stat.mask.UID or
            stat.uid != linux.geteuid() or stat.mode & 0o077 != 0) return error.UnsafeCacheDirectory;

        var boot_id: [37]u8 = undefined;
        const actual = try std.Io.Dir.cwd().readFile(io, "/proc/sys/kernel/random/boot_id", &boot_id); // allow-hardcoded: Linux 固定 procfs 接口
        if (actual.len != boot_id.len) return error.InvalidBootId;
        return .{ .io = io, .dir = dir, .cfg = cfg, .boot_id = boot_id };
    }

    pub fn close(self: Cache) void {
        self.dir.close(self.io);
    }

    pub fn key(self: Cache, profile: Key, name: []const u8, query_type: dns.QueryType) ?Key {
        _ = dns.Query.initStream(name, query_type, 0, 0) catch return null;
        const normalized = if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
        var lower: [dns.max_name_len]u8 = undefined;
        const domain = std.ascii.lowerString(&lower, normalized);
        var hash = Hash.init(.{});
        hash.update("zldns-cache-v1");
        hash.update(&self.boot_id);
        hash.update(&profile);
        hash.update(&.{@intFromEnum(query_type)});
        hash.update(domain);
        return hash.finalResult();
    }

    pub fn get(self: Cache, key_value: Key, query_type: dns.QueryType) ?Answer {
        var path_buf: [32]u8 = undefined;
        const path = self.slotPath(key_value, &path_buf) catch return null;
        var buf: [entry_size + 1]u8 = undefined;
        const record = self.dir.readFile(self.io, path, &buf) catch return null;
        if (record.len != entry_size or !std.mem.eql(u8, record[0..Hash.digest_length], &key_value)) return null;
        const expires = std.mem.readInt(i64, record[Hash.digest_length..][0..8], .big);
        const current_ms = self.now();
        if (expires <= current_ms or expires - current_ms > @as(i64, self.cfg.max_ttl) * 1000) return null;
        if (record[Hash.digest_length + 8] != @intFromEnum(query_type)) return null;
        const count = record[entry_header - 1];
        if (count == 0 or count > dns.max_addresses) return null;

        var answer: Answer = .{};
        switch (query_type) {
            .a => {
                answer.a.count = count;
                @memcpy(std.mem.sliceAsBytes(answer.a.addresses[0..count]), record[entry_header..][0 .. @as(usize, count) * 4]);
            },
            .aaaa => {
                answer.aaaa.count = count;
                @memcpy(std.mem.sliceAsBytes(answer.aaaa.addresses[0..count]), record[entry_header..][0 .. @as(usize, count) * 16]);
            },
        }
        return answer;
    }

    pub fn put(self: Cache, key_value: Key, query_type: dns.QueryType, answer: Answer, ttl_ms: u64) !void {
        const lifetime_ms: i64 = @intCast(@min(ttl_ms, @as(u64, self.cfg.max_ttl) * 1000));
        if (lifetime_ms == 0) return;
        const count = switch (query_type) {
            .a => answer.a.count,
            .aaaa => answer.aaaa.count,
        };
        if (count == 0 or count > dns.max_addresses) return;

        var record: [entry_size]u8 = @splat(0);
        @memcpy(record[0..Hash.digest_length], &key_value);
        std.mem.writeInt(i64, record[Hash.digest_length..][0..8], self.now() + lifetime_ms, .big);
        record[Hash.digest_length + 8] = @intFromEnum(query_type);
        record[entry_header - 1] = @intCast(count);
        const addresses = switch (query_type) {
            .a => std.mem.sliceAsBytes(answer.a.addresses[0..count]),
            .aaaa => std.mem.sliceAsBytes(answer.aaaa.addresses[0..count]),
        };
        @memcpy(record[entry_header..][0..addresses.len], addresses);

        var path_buf: [32]u8 = undefined;
        const path = try self.slotPath(key_value, &path_buf);
        var file = try self.dir.createFileAtomic(self.io, path, .{ .permissions = .fromMode(0o600), .replace = true });
        defer file.deinit(self.io);
        try file.file.writeStreamingAll(self.io, &record);
        try file.replace(self.io);
    }

    fn now(self: Cache) i64 {
        return std.Io.Clock.boot.now(self.io).toMilliseconds();
    }

    fn slotPath(self: Cache, key_value: Key, buffer: []u8) ![]const u8 {
        return std.fmt.bufPrint(buffer, "zldns-v1-{d}", .{slotFor(key_value, self.cfg.capacity)});
    }
};

pub fn slotFor(key_value: Key, capacity: u16) u16 {
    return std.mem.readInt(u16, key_value[0..2], .big) % capacity;
}

pub fn hashField(hash: *Hash, value: []const u8) void {
    var len: [8]u8 = undefined;
    std.mem.writeInt(u64, &len, value.len, .big);
    hash.update(&len);
    hash.update(value);
}

test "cache: slot mapping is stable and bounded" {
    var key: Key = @splat(0);
    key[0] = 0x12;
    key[1] = 0x34;
    try std.testing.expectEqual(@as(u16, 0x1234 % 7), slotFor(key, 7));
    try std.testing.expectEqual(@as(u16, 0), slotFor(key, 1));
}

test "cache: hashField frames values so boundaries cannot collide" {
    var a = Hash.init(.{});
    var b = Hash.init(.{});
    hashField(&a, "ab");
    hashField(&b, "a");
    const digest_a = a.finalResult();
    const digest_b = b.finalResult();
    try std.testing.expect(!std.mem.eql(u8, &digest_a, &digest_b));
}

test "cache: put and get round-trip an unexpired A answer" {
    const io = std.testing.io;
    var random: [8]u8 = undefined;
    const got = std.os.linux.getrandom(&random, random.len, 0);
    try std.testing.expectEqual(random.len, got);
    const tag = std.fmt.bytesToHex(random, .lower);
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/zldns-cache-{s}", .{tag[0..]});
    const cfg: Config.Cache = .{ .directory = path, .capacity = 8, .max_ttl = 60 };
    const store = try Cache.open(io, cfg);
    defer std.Io.Dir.cwd().deleteTree(io, path) catch |err| {
        std.log.warn("cache test cleanup failed: {s}", .{@errorName(err)});
    };
    defer store.close();

    const profile: Key = @splat(9);
    const key = store.key(profile, "Example.COM.", .a) orelse return error.InvalidCacheKey;
    var answer: Answer = .{};
    answer.a.count = 2;
    answer.a.addresses[0] = .{ 192, 0, 2, 1 };
    answer.a.addresses[1] = .{ 198, 51, 100, 2 };
    try store.put(key, .a, answer, 30_000);

    const hit = store.get(key, .a) orelse return error.CacheMiss;
    try std.testing.expectEqual(@as(usize, 2), hit.a.count);
    try std.testing.expectEqualSlices(u8, &answer.a.addresses[0], &hit.a.addresses[0]);
    try std.testing.expectEqualSlices(u8, &answer.a.addresses[1], &hit.a.addresses[1]);
    try std.testing.expect(store.get(key, .aaaa) == null);
}
