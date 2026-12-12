//! HTTP/1.x 请求与响应的解析与构造。
const std = @import("std");

pub const max_headers = 8192;
pub const media_type = "application/dns-message";

pub const Response = struct {
    status: u16,
    body: []const u8,
    age: u32 = 0,
    limit: u32 = std.math.maxInt(u32),
};

pub const ParseError = error{
    Incomplete,
    InvalidStatusLine,
    InvalidHeader,
    DuplicateHeader,
    MissingLength,
    InvalidLength,
    BodyTooLarge,
    UnsupportedVersion,
    NotHttp,
    EmptyBody,
};

pub const Request = struct {
    method: Method,
    target: []const u8,
    path: []const u8,
    query: []const u8,
    content_type: []const u8,
    content_length: usize,
    has_length: bool,
    body: []const u8,
};

pub const Method = enum { get, post, other };

pub fn buildPost(buf: []u8, host: []const u8, path: []const u8, body: []const u8) ![]const u8 {
    const head = try std.fmt.bufPrint(buf, "POST {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: {s}\r\nAccept: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ path, host, media_type, media_type, body.len });
    if (head.len + body.len > buf.len) return error.NoSpaceLeft;
    @memcpy(buf[head.len..][0..body.len], body);
    return buf[0 .. head.len + body.len];
}

/// 解析 HTTP/1.x 响应，`out` 接收消息体。
pub fn parseResponse(data: []const u8, out: []u8) ParseError!Response {
    const header_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse return error.Incomplete;
    const head = data[0..header_end];
    const rest = data[header_end + 4 ..];

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.InvalidStatusLine;
    const status = try parseStatus(status_line);

    var content_length: ?usize = null;
    var chunked = false;
    var age: u32 = 0;
    var limit: u32 = std.math.maxInt(u32);
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidLength;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (!std.ascii.eqlIgnoreCase(value, "chunked")) return error.InvalidHeader;
            chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "age")) {
            age = std.fmt.parseUnsigned(u32, value, 10) catch std.math.maxInt(u32);
        } else if (std.ascii.eqlIgnoreCase(name, "cache-control")) {
            var directives = std.mem.splitScalar(u8, value, ',');
            while (directives.next()) |raw| {
                const directive = std.mem.trim(u8, raw, " \t");
                const eq = std.mem.indexOfScalar(u8, directive, '=');
                const key = if (eq) |i| directive[0..i] else directive;
                if (std.ascii.eqlIgnoreCase(key, "no-store") or std.ascii.eqlIgnoreCase(key, "no-cache")) limit = 0;
                if (std.ascii.eqlIgnoreCase(key, "max-age")) {
                    if (eq) |i| {
                        const seconds = std.fmt.parseUnsigned(u32, std.mem.trim(u8, directive[i + 1 ..], "\""), 10) catch 0;
                        limit = @min(limit, seconds -| age);
                    } else limit = 0;
                }
            }
        }
    }

    if (chunked) {
        if (content_length != null) return error.InvalidHeader;
        const body = try decodeChunked(rest, out);
        return .{ .status = status, .body = body, .age = age, .limit = limit };
    }
    const length = content_length orelse rest.len;
    if (rest.len < length) return error.Incomplete;
    if (length > out.len) return error.BodyTooLarge;
    @memcpy(out[0..length], rest[0..length]);
    return .{ .status = status, .body = out[0..length], .age = age, .limit = limit };
}

fn decodeChunked(data: []const u8, out: []u8) ParseError![]const u8 {
    var pos: usize = 0;
    var written: usize = 0;
    while (true) {
        const line_end = std.mem.indexOf(u8, data[pos..], "\r\n") orelse return error.Incomplete;
        const line = data[pos .. pos + line_end];
        const extension = std.mem.indexOfScalar(u8, line, ';') orelse line.len;
        const size_text = std.mem.trim(u8, line[0..extension], " \t");
        if (size_text.len == 0) return error.InvalidLength;
        const size = std.fmt.parseUnsigned(usize, size_text, 16) catch return error.InvalidLength;
        pos += line_end + 2;
        if (size == 0) return out[0..written];
        if (size > out.len - written) return error.BodyTooLarge;
        if (data.len < pos + size + 2) return error.Incomplete;
        @memcpy(out[written..][0..size], data[pos..][0..size]);
        written += size;
        pos += size;
        if (data[pos] != '\r' or data[pos + 1] != '\n') return error.InvalidHeader;
        pos += 2;
    }
}

fn parseStatus(line: []const u8) ParseError!u16 {
    if (!std.mem.startsWith(u8, line, "HTTP/1.")) return error.NotHttp;
    const space = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidStatusLine;
    if (space + 4 > line.len) return error.InvalidStatusLine;
    return std.fmt.parseUnsigned(u16, line[space + 1 .. space + 4], 10) catch error.InvalidStatusLine;
}

/// 解析 HTTP/1.x 请求头并定位其声明的消息体。
pub fn parseRequest(data: []const u8) ParseError!Request {
    const header_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse return error.Incomplete;
    const head = data[0..header_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const request_line = lines.next() orelse return error.InvalidStatusLine;
    const first = std.mem.indexOfScalar(u8, request_line, ' ') orelse return error.InvalidStatusLine;
    const second = std.mem.indexOfScalarPos(u8, request_line, first + 1, ' ') orelse return error.InvalidStatusLine;
    const method_text = request_line[0..first];
    const target = request_line[first + 1 .. second];
    const version = request_line[second + 1 ..];
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0"))
        return error.UnsupportedVersion;
    const method: Method = if (std.mem.eql(u8, method_text, "GET"))
        .get
    else if (std.mem.eql(u8, method_text, "POST"))
        .post
    else
        .other;

    var content_length: ?usize = null;
    var content_type: []const u8 = "";
    var saw_type = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (!validHeaderName(name)) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (content_length != null) return error.DuplicateHeader;
            content_length = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidLength;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (saw_type) return error.DuplicateHeader;
            saw_type = true;
            content_type = value;
        }
    }

    const length = content_length orelse 0;
    const body_start = header_end + 4;
    if (length > 65535) return error.BodyTooLarge;
    if (data.len < body_start + length) return error.Incomplete;

    const qmark = std.mem.indexOfScalar(u8, target, '?');
    return .{
        .method = method,
        .target = target,
        .path = if (qmark) |i| target[0..i] else target,
        .query = if (qmark) |i| target[i + 1 ..] else "",
        .content_type = content_type,
        .content_length = length,
        .has_length = content_length != null,
        .body = data[body_start .. body_start + length],
    };
}

fn validHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "!#$%&'*+.^_`|~-", ch) == null)
            return false;
    }
    return true;
}

pub fn buildResponse(buf: []u8, status: []const u8, body: []const u8) ![]const u8 {
    var head_buf: [256]u8 = undefined;
    const head = try std.fmt.bufPrint(&head_buf, "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ status, media_type, body.len });
    if (head.len + body.len > buf.len) return error.NoSpaceLeft;
    @memcpy(buf[0..head.len], head);
    @memcpy(buf[head.len..][0..body.len], body);
    return buf[0 .. head.len + body.len];
}

pub fn badRequest(buf: []u8, status: []const u8) ![]const u8 {
    return buildResponse(buf, status, "");
}

pub fn decodeBase64Url(buf: []u8, text: []const u8) ![]const u8 {
    const trimmed = std.mem.trimEnd(u8, text, "=");
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const size = try decoder.calcSizeForSlice(trimmed);
    if (size > buf.len) return error.NoSpaceLeft;
    try decoder.decode(buf[0..size], trimmed);
    return buf[0..size];
}

test "http1: parses a DoH POST request" {
    const raw = "POST /dns-query HTTP/1.1\r\nHost: x\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabc";
    const req = try parseRequest(raw);
    try std.testing.expectEqual(Method.post, req.method);
    try std.testing.expectEqualStrings("/dns-query", req.path);
    try std.testing.expectEqualStrings("abc", req.body);
    try std.testing.expectEqual(@as(usize, 3), req.content_length);
}

test "http1: parses age and max-age cache directives" {
    const raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAge: 10\r\nCache-Control: max-age=60\r\n\r\nhi";
    var out: [16]u8 = undefined;
    const res = try parseResponse(raw, &out);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqual(@as(u32, 10), res.age);
    try std.testing.expectEqual(@as(u32, 50), res.limit);
    try std.testing.expectEqualStrings("hi", res.body);
}

test "http1: decodes a chunked DoH response" {
    const raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n";
    var out: [16]u8 = undefined;
    const res = try parseResponse(raw, &out);
    try std.testing.expectEqualStrings("abcde", res.body);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), res.limit);
}

test "http1: incomplete chunked response asks for more bytes" {
    const raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab";
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.Incomplete, parseResponse(raw, &out));
}

test "http1: unsupported or conflicting transfer encodings fail" {
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.InvalidHeader, parseResponse(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
        &out,
    ));
    try std.testing.expectError(error.InvalidHeader, parseResponse(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx",
        &out,
    ));
}

test "http1: no-store disables caching" {
    const raw = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nCache-Control: no-store\r\n\r\nx";
    var out: [4]u8 = undefined;
    const res = try parseResponse(raw, &out);
    try std.testing.expectEqual(@as(u32, 0), res.limit);
}

test "http1: GET request parses path and query without a body" {
    const raw = "GET /dns-query?dns=abc HTTP/1.1\r\nHost: x\r\n\r\n";
    const req = try parseRequest(raw);
    try std.testing.expectEqual(Method.get, req.method);
    try std.testing.expectEqualStrings("/dns-query", req.path);
    try std.testing.expectEqualStrings("dns=abc", req.query);
    try std.testing.expectEqual(false, req.has_length);
    try std.testing.expectEqualStrings("", req.body);
}

test "http1: duplicate Content-Length is rejected" {
    const raw = "POST /dns-query HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na";
    try std.testing.expectError(error.DuplicateHeader, parseRequest(raw));
}

test "http1: Transfer-Encoding is rejected" {
    const raw = "POST /dns-query HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    try std.testing.expectError(error.InvalidHeader, parseRequest(raw));
}

test "http1: unsupported HTTP version is rejected" {
    const raw = "GET /dns-query HTTP/2.0\r\nHost: x\r\n\r\n";
    try std.testing.expectError(error.UnsupportedVersion, parseRequest(raw));
}

test "http1: declared body above 65535 is rejected before waiting for bytes" {
    const raw = "POST /dns-query HTTP/1.1\r\nContent-Length: 65536\r\n\r\n";
    try std.testing.expectError(error.BodyTooLarge, parseRequest(raw));
}

test "http1: buildResponse frames status, media type, and no-store" {
    var buf: [256]u8 = undefined;
    const response = try buildResponse(&buf, "200 OK", "abc");
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "Content-Type: application/dns-message") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Cache-Control: no-store") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Content-Length: 3") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\nabc"));
}

test "http1: base64url decodes padded and unpadded input and rejects garbage" {
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("hi", try decodeBase64Url(&buf, "aGk"));
    try std.testing.expectEqualStrings("hi", try decodeBase64Url(&buf, "aGk="));
    try std.testing.expectError(error.InvalidCharacter, decodeBase64Url(&buf, "!!!!"));
}
