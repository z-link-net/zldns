//! TLS 服务端连接的握手与记录读写。
const std = @import("std");
const zlcore = @import("zlcore");
const cancel = @import("cancel.zig");
const net = @import("net_util.zig");

const Engine = zlcore.impl.default_tls.SoftwareServerConn;
const Server = zlcore.traits.tls.TlsServer;
const Credentials = zlcore.impl.tls_handshake.CertificateCredentials;
const linux = std.os.linux;

const max_record = 5 + 16384 + 2048;
const max_server_flight = 32768;
const max_plain_chunk = 16000;

pub const Conn = struct {
    fd: i32,
    engine: Engine,
    server: Server,
    record: [max_record]u8 = undefined,
    output: [max_server_flight]u8 = undefined,
    handshake_pending: [max_record]u8 = undefined,

    pub fn init(allocator: std.mem.Allocator, fd: i32, creds: *const Credentials) *Conn {
        const self = allocator.create(Conn) catch @panic("out of memory");
        self.* = .{
            .fd = fd,
            .engine = Engine.init(allocator, .tls_aes_128_gcm_sha256),
            .server = undefined,
        };
        self.engine.creds = creds;
        self.engine.cert_entries = creds.cert_entries;
        self.server = self.engine.interface();
        return self;
    }

    pub fn deinit(self: *Conn, allocator: std.mem.Allocator) void {
        self.server.close();
        allocator.destroy(self);
    }

    pub fn handshake(self: *Conn, timeout_ms: u32) !void {
        var sent_flight = false;
        var pending_len: usize = 0;
        while (!cancel.requested()) {
            const record = try self.readRecord(timeout_ms);
            if (pending_len + record.len > self.handshake_pending.len) return error.HandshakeTooLarge;
            @memcpy(self.handshake_pending[pending_len..][0..record.len], record);
            pending_len += record.len;
            const result = try self.server.handshake(self.handshake_pending[0..pending_len], &self.output);
            switch (result) {
                .completed => {
                    if (pending_len == record.len) pending_len = 0;
                    if (self.engine.state == .wait_client_finished) {
                        if (sent_flight) return error.InvalidHandshake;
                        try net.writeAll(self.fd, self.output[0..self.engine.handshake_flight_len], timeout_ms);
                        sent_flight = true;
                        continue;
                    }
                    if (self.engine.state == .established) return;
                },
                .need_read => continue,
                .need_write => return error.HandshakeTooLarge,
                .err => |err| return err,
            }
        }
        return error.Cancelled;
    }

    pub fn readPlain(self: *Conn, timeout_ms: u32, out: []u8) !usize {
        if (self.engine.input_bio.readableBytes() > 0) {
            const n = try self.server.read(out);
            if (n > 0) return n;
        }
        const record = try self.readRecord(timeout_ms);
        if (record.len > 0 and record[0] == 0x15) return 0;
        self.engine.input_bio.reset(record);
        return try self.server.read(out);
    }

    pub fn writePlain(self: *Conn, timeout_ms: u32, data: []const u8) !void {
        var offset: usize = 0;
        while (offset < data.len) {
            const chunk = data[offset..@min(data.len, offset + max_plain_chunk)];
            self.engine.output_bio.reset(&self.output);
            _ = try self.server.write(chunk);
            try net.writeAll(self.fd, self.engine.output_bio.getCommitted(), timeout_ms);
            offset += chunk.len;
        }
    }

    fn readRecord(self: *Conn, timeout_ms: u32) ![]const u8 {
        var header: [5]u8 = undefined;
        try net.readExact(self.fd, &header, timeout_ms);
        if (header[0] < 20 or header[0] > 24 or header[1] != 0x03) return error.InvalidRecordHeader;
        const length = std.mem.readInt(u16, header[3..5], .big);
        if (length > 16384 + 2048) return error.InvalidRecordLength;
        @memcpy(self.record[0..5], &header);
        try net.readExact(self.fd, self.record[5..][0..length], timeout_ms);
        return self.record[0 .. 5 + length];
    }
};
