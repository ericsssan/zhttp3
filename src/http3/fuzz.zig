// HTTP/3 fuzz targets.
//
// `zig build test` and `zig build fuzz` run each target on its seed inputs;
// adding `--fuzz=<N>` lets the fuzzer mutate them. QPACK and Huffman targets
// are in src/qpack/fuzz.zig.

const std = @import("std");
const authority = @import("authority.zig");
const varint = @import("varint.zig");
const frame = @import("frame.zig");
const settings = @import("settings.zig");
const stream = @import("stream.zig");
const push = @import("push.zig");
const connection = @import("connection.zig");
const server_types = @import("server_types");
const qpack = @import("qpack");

const Request = server_types.Request;
const Response = server_types.Response;
const testing = std.testing;

/// Seeds in the format `std.testing.Smith.slice` reads when a fuzz test runs
/// without the fuzzer: a little-endian u32 length, then the bytes.
fn smithCorpus(comptime seeds: []const []const u8) [seeds.len][]const u8 {
    var out: [seeds.len][]const u8 = undefined;
    for (seeds, 0..) |s, i| {
        const encoded = std.mem.toBytes(std.mem.nativeToLittle(u32, s.len)) ++ s[0..s.len].*;
        out[i] = &encoded;
    }
    return out;
}

/// A frame with a payload of at most 63 bytes, so both fields take one byte.
fn shortFrame(comptime frame_type: u8, comptime payload: []const u8) []const u8 {
    return &([_]u8{ frame_type, payload.len } ++ payload[0..payload.len].*);
}

// ----------------------------------------------------------------------------
// Varints, frames and the other wire codecs: decode → encode → decode
// ----------------------------------------------------------------------------

fn checkCodecs(input: []const u8) !void {
    var out: [600]u8 = undefined;

    if (varint.decode(input)) |r| {
        const n = try varint.encode(&out, r.value);
        const again = try varint.decode(out[0..n]);
        try testing.expectEqual(r.value, again.value);
        try testing.expectEqual(n, again.consumed);
        // A minimally encoded input comes back byte for byte.
        if (r.consumed == n) try testing.expectEqualSlices(u8, input[0..n], out[0..n]);
    } else |_| {}

    if (frame.parseHeader(input)) |h| {
        try testing.expect(h.header_len <= input.len);
        const n = try frame.writeHeader(&out, h.frame_type, h.payload_len);
        const again = try frame.parseHeader(out[0..n]);
        try testing.expectEqual(h.frame_type, again.frame_type);
        try testing.expectEqual(h.payload_len, again.payload_len);
        try testing.expectEqual(n, again.header_len);
    } else |_| {}

    inline for (.{
        .{ frame.parseGoaway, frame.writeGoaway, frame.FrameType.goaway },
        .{ frame.parseCancelPush, frame.writeCancelPush, frame.FrameType.cancel_push },
        .{ frame.parseMaxPushId, frame.writeMaxPushId, frame.FrameType.max_push_id },
    }) |codec| {
        const parse, const write, const frame_type = codec;
        if (parse(input)) |id| {
            const n = try write(&out, id);
            const h = try frame.parseHeader(out[0..n]);
            try testing.expectEqual(frame_type, h.frame_type);
            try testing.expectEqual(n - h.header_len, h.payload_len);
            try testing.expectEqual(id, try parse(out[h.header_len..n]));
        } else |_| {}
    }

    if (push.parsePushPromise(input)) |p| {
        const n = try push.writePushPromise(&out, p.push_id, p.header_block);
        const h = try frame.parseHeader(out[0..n]);
        try testing.expectEqual(frame.FrameType.push_promise, h.frame_type);
        try testing.expectEqual(n - h.header_len, h.payload_len);
        const again = try push.parsePushPromise(out[h.header_len..n]);
        try testing.expectEqual(p.push_id, again.push_id);
        try testing.expectEqualSlices(u8, p.header_block, again.header_block);
    } else |_| {}

    if (push.parsePushStreamOpening(input)) |p| {
        const n = try push.writePushStreamOpening(&out, p.push_id);
        const again = try push.parsePushStreamOpening(out[0..n]);
        try testing.expectEqual(p.push_id, again.push_id);
        try testing.expectEqual(n, again.consumed);
    } else |_| {}

    if (stream.parseStreamType(input)) |s| {
        const n = try stream.writeStreamType(&out, s.stream_type);
        try testing.expectEqual(s.stream_type, (try stream.parseStreamType(out[0..n])).stream_type);
    } else |_| {}
}

const codec_seeds = [_][]const u8{
    // RFC 9000 §A.1 varint examples.
    &.{ 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c },
    &.{ 0x9d, 0x7f, 0x3e, 0x7d },
    &.{ 0x7b, 0xbd },
    &.{0x25},
    &.{ 0x40, 0x25 },
    // A frame header, a push promise payload and a push stream opening.
    &.{ 0x80, 0x0f, 0x07, 0x00, 0x07 },
    &.{ 0x03, 0x00, 0x00, 0xd1 },
    &.{ 0x01, 0x07 },
};
const codec_corpus = smithCorpus(&codec_seeds);

fn fuzzCodecs(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkCodecs(buf[0..len]);
}

test "fuzz: varint and frame codecs round-trip" {
    try testing.fuzz({}, fuzzCodecs, .{ .corpus = &codec_corpus });
}

// ----------------------------------------------------------------------------
// SETTINGS payload
// ----------------------------------------------------------------------------

fn checkSettings(payload: []const u8) !void {
    const decoded = settings.decodePayload(payload) catch return;
    var out: [64]u8 = undefined;
    const n = try settings.encodePayload(decoded, &out);
    try testing.expectEqual(decoded, try settings.decodePayload(out[0..n]));
}

const settings_seeds = [_][]const u8{
    "",
    // All three known settings: 4096, 65536, 100.
    &.{ 0x01, 0x50, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x07, 0x40, 0x64 },
    // Unknown identifier, duplicate, HTTP/2 identifier, truncated pairs.
    &.{ 0x40, 0xff, 0x01, 0x01, 0x42, 0x00 },
    &.{ 0x01, 0x00, 0x01, 0x00 },
    &.{ 0x02, 0x00 },
    &.{0x06},
    &.{ 0x06, 0x40 },
};
const settings_corpus = smithCorpus(&settings_seeds);

fn fuzzSettings(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkSettings(buf[0..len]);
}

test "fuzz: SETTINGS payload" {
    try testing.fuzz({}, fuzzSettings, .{ .corpus = &settings_corpus });
}

// ----------------------------------------------------------------------------
// Control stream
// ----------------------------------------------------------------------------

const Conn = connection.Connection(.{
    .max_header_fields = 16,
    .max_header_string_buf = 256,
    .max_request_header_block = 256,
    .max_request_body_size = 64,
    .max_request_skipped_size = 64,
});

fn newControlConn() Conn {
    // Some promised pushes, so that CANCEL_PUSH can be accepted.
    return .{ .next_push_id = 4, .max_client_request_streams = 100 };
}

/// Feed `input` to the control stream parser whole, then in pieces the way a
/// transport delivers it. Both must end in the same state.
fn checkControlStream(input: []const u8) !void {
    var whole = newControlConn();
    var whole_consumed: ?usize = null;
    if (whole.processControlBytes(input)) |n| {
        try testing.expect(n <= input.len);
        whole_consumed = n;
    } else |err| {
        _ = connection.controlErrorCode(err);
        // Errors are sticky.
        try testing.expectError(err, whole.processControlBytes(""));
    }

    for ([_]usize{ 1, 3, 7 }) |chunk| {
        var conn = newControlConn();
        var start: usize = 0;
        var end: usize = 0;
        while (end < input.len) {
            end = @min(end + chunk, input.len);
            const n = conn.processControlBytes(input[start..end]) catch break;
            try testing.expect(n <= end - start);
            start += n;
        }
        try testing.expectEqual(whole.control_error, conn.control_error);
        if (whole_consumed) |n| try testing.expectEqual(n, start);
        try testing.expectEqual(whole.peer_settings, conn.peer_settings);
        try testing.expectEqual(whole.peer_settings_received, conn.peer_settings_received);
        try testing.expectEqual(whole.max_push_id, conn.max_push_id);
        try testing.expectEqual(whole.peer_goaway_id, conn.peer_goaway_id);
        try testing.expectEqual(whole.control_skip_remaining, conn.control_skip_remaining);
        const count = whole.request_priority_update_count;
        try testing.expectEqual(count, conn.request_priority_update_count);
        for (whole.request_priority_updates[0..count], conn.request_priority_updates[0..count]) |a, b| {
            try testing.expectEqual(a, b);
        }
    }
}

const empty_settings = shortFrame(0x04, "");

/// A PRIORITY_UPDATE frame for a request stream ID, written as a two-byte varint.
fn priorityUpdate(comptime stream_id: u14, comptime value: []const u8) []const u8 {
    const id = [_]u8{ 0x40 | @as(u8, stream_id >> 8), @truncate(stream_id) };
    return &([_]u8{ 0x80, 0x0f, 0x07, 0x00, id.len + value.len } ++ id ++ value[0..value.len].*);
}

/// One PRIORITY_UPDATE for each of the first `count` request streams.
fn priorityUpdates(comptime count: usize) []const u8 {
    var out: []const u8 = "";
    for (0..count) |i| out = out ++ priorityUpdate(4 * i, "u=4");
    return out;
}

const control_seeds = [_][]const u8{
    empty_settings,
    shortFrame(0x04, &.{ 0x01, 0x50, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00 }) ++
        shortFrame(0x0d, &.{0x08}) ++ shortFrame(0x07, &.{0x04}) ++ shortFrame(0x03, &.{0x01}),
    // PRIORITY_UPDATE (type 0xf0700) for streams 0 and 4.
    empty_settings ++ [_]u8{ 0x80, 0x0f, 0x07, 0x00, 0x07, 0x00 } ++ "u=1, i" ++
        [_]u8{ 0x80, 0x0f, 0x07, 0x00, 0x04, 0x04 } ++ "u=7",
    // Repeated PRIORITY_UPDATE: stream 0 again after stream 4, then more
    // streams than are retained.
    empty_settings ++ priorityUpdate(0, "u=1") ++ priorityUpdate(4, "u=2") ++
        priorityUpdate(0, "u=5, i") ++ priorityUpdates(connection.max_request_priority_updates + 1),
    // Grease frame, then MAX_PUSH_ID going up and down.
    empty_settings ++ shortFrame(0x21, "abc") ++ shortFrame(0x0d, &.{0x08}) ++ shortFrame(0x0d, &.{0x07}),
    // Errors: no SETTINGS first, second SETTINGS, DATA, trailing bytes.
    shortFrame(0x07, &.{0x00}),
    empty_settings ++ empty_settings,
    empty_settings ++ shortFrame(0x00, "x"),
    empty_settings ++ shortFrame(0x07, &.{ 0x00, 0x00 }),
};
const control_corpus = smithCorpus(&control_seeds);

fn fuzzControlStream(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkControlStream(buf[0..len]);
}

test "fuzz: control stream" {
    try testing.fuzz({}, fuzzControlStream, .{ .corpus = &control_corpus });
}

// ----------------------------------------------------------------------------
// Unidirectional streams
// ----------------------------------------------------------------------------

/// What a peer's unidirectional streams left behind.
const UniOutcome = struct {
    kinds: [4]connection.UniStream.Kind,
    err: ?connection.UniStreamError,
    used: [4]usize,
};

/// Deliver each part of `input`, split at 0xff, on its own stream in pieces of
/// `chunk` bytes. A stream after an odd-numbered one is closed first.
fn runUniStreams(input: []const u8, chunk: usize) !UniOutcome {
    var conn = newControlConn();
    var out: UniOutcome = .{ .kinds = @splat(.pending), .err = null, .used = @splat(0) };
    var parts = std.mem.splitScalar(u8, input, 0xff);
    for (&out.kinds, &out.used, 0..) |*kind, *used, i| {
        const part = parts.next() orelse break;
        var uni: connection.UniStream = .{};
        defer kind.* = uni.kind;
        var end: usize = 0;
        while (end < part.len) {
            end = @min(end + chunk, part.len);
            const n = conn.processUniStream(&uni, part[used.*..end]) catch |err| {
                out.err = err;
                break;
            };
            try testing.expect(n <= end - used.*);
            used.* += n;
        }
        if (out.err == null and i % 2 == 1) {
            conn.uniStreamClosed(&uni) catch |err| {
                out.err = err;
            };
        }
        if (out.err) |err| {
            _ = connection.uniStreamAction(err);
            try testing.expectError(err, conn.processUniStream(&uni, ""));
            break;
        }
    }
    return out;
}

fn checkUniStreams(input: []const u8) !void {
    const whole = try runUniStreams(input, @max(input.len, 1));
    for ([_]usize{ 1, 3, 7 }) |chunk| {
        const split = try runUniStreams(input, chunk);
        try testing.expectEqual(whole.err, split.err);
        // After an error, how much was used up depends on the split.
        if (whole.err == null) try testing.expectEqual(whole, split);
    }
}

const uni_seeds = [_][]const u8{
    // Control, an unknown type, then QPACK encoder and decoder.
    [_]u8{0x00} ++ empty_settings ++ [_]u8{ 0xff, 0x21, 'z', 0xff, 0x02, 0x20 },
    &.{ 0x21, 0xff, 0x40, 0x03, 0xff, 0x80, 0x00 },
    // Errors: two control streams, a push stream, a closed encoder stream.
    [_]u8{0x00} ++ empty_settings ++ [_]u8{ 0xff, 0x00 },
    &.{ 0x01, 0x00 },
    &.{ 0x21, 0xff, 0x02 },
};
const uni_corpus = smithCorpus(&uni_seeds);

fn fuzzUniStreams(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkUniStreams(buf[0..len]);
}

test "fuzz: unidirectional streams" {
    try testing.fuzz({}, fuzzUniStreams, .{ .corpus = &uni_corpus });
}

// ----------------------------------------------------------------------------
// Authority
// ----------------------------------------------------------------------------

fn checkAuthority(input: []const u8) !void {
    const a = authority.parse(input) orelse return;
    try testing.expect(a.host.len > 0);
    try testing.expect(std.mem.startsWith(u8, input, a.host));
    try testing.expect(std.mem.indexOfAny(u8, a.host, authority.invalid_chars ++ "@") == null);
    // Brackets enclose the whole host or are absent, and only a host in
    // brackets has a colon.
    const literal = a.host[0] == '[';
    const inner = if (literal) a.host[1 .. a.host.len - 1] else a.host;
    if (literal) try testing.expectEqual(']', a.host[a.host.len - 1]);
    try testing.expect(std.mem.indexOfAny(u8, inner, if (literal) "[]%" else "[]:") == null);

    const rest = input[a.host.len..];
    const port = a.port orelse return testing.expect(rest.len == 0 or std.mem.eql(u8, rest, ":"));
    try testing.expectEqual(':', rest[0]);
    // Without its leading zeros, the port is the shortest form of its value.
    var buf: [5]u8 = undefined;
    const shortest = try std.fmt.bufPrint(&buf, "{d}", .{port});
    try testing.expect(std.mem.endsWith(u8, rest, shortest));
    for (rest[1 .. rest.len - shortest.len]) |c| try testing.expectEqual('0', c);
}

const authority_corpus = smithCorpus(&.{
    "host",                  "host:",        "host:443",        "host:00443",
    "host:65536",            "host:abc",     "[::1]:443",       "[::1",
    "[::1]443",              "::1",          "[fe80::1%25en0]", "[v1.a:b]:443",
    "[1:2:3:4:5:6:7:8]:443", "[1:2::7:8]:0", "[::192.0.2.1]:",  "user@host:443",
});

fn fuzzAuthority(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    try checkAuthority(buf[0..len]);
}

test "fuzz: authority" {
    try testing.fuzz({}, fuzzAuthority, .{ .corpus = &authority_corpus });
}

// ----------------------------------------------------------------------------
// Request stream
// ----------------------------------------------------------------------------

/// What the last request handler saw. Handlers take no context argument.
var seen: struct {
    called: bool,
    body: [64]u8,
    body_len: usize,
    /// The regular fields the response should carry, copied from the request.
    fields: [server_types.MAX_HEADERS]qpack.Field,
    field_count: usize,
    /// Whether the request was HEAD, so its response has no body.
    head: bool,
    /// The path of the request, which the handler also promises.
    path: []const u8,
    /// The cookie value, or null without one, and the number of cookie fields.
    cookie: ?[]const u8,
    cookie_count: usize,
    strings: [4096]u8,
    strings_len: usize,

    fn copy(self: *@This(), s: []const u8) []const u8 {
        const out = self.strings[self.strings_len..][0..s.len];
        @memcpy(out, s);
        self.strings_len += s.len;
        return out;
    }
} = undefined;

/// Add a field to the response and remember it.
fn echoField(res: *Response, name: []const u8, value: []const u8) void {
    res.headers.add(name, value) catch unreachable;
    seen.fields[seen.field_count] = .{ .name = seen.copy(name), .value = seen.copy(value) };
    seen.field_count += 1;
}

/// Echo the request into the response and a push promise.
fn echoHandler(req: *const Request, res: *Response) void {
    seen.called = true;
    seen.body_len = req.body.len;
    @memcpy(seen.body[0..req.body.len], req.body);

    seen.head = std.mem.eql(u8, req.method, "HEAD");
    if (!seen.head) res.body = req.body;
    const tunnel = std.mem.eql(u8, req.method, "CONNECT");
    seen.field_count = 0;
    seen.strings_len = 0;
    seen.path = seen.copy(req.path);
    seen.cookie = null;
    seen.cookie_count = 0;
    echoField(res, "x-method", req.method);
    echoField(res, "x-path", req.path);
    echoField(res, "x-query", req.query);
    for (req.headers.items()) |h| {
        // `te: trailers` is valid in a request but not in a response.
        if (std.mem.eql(u8, h.name, "te")) continue;
        // Nor is content-length in a 2xx reply to CONNECT.
        if (tunnel and std.mem.eql(u8, h.name, "content-length")) continue;
        if (std.mem.eql(u8, h.name, "cookie")) {
            seen.cookie = seen.copy(h.value);
            seen.cookie_count += 1;
            // Joining an empty last line leaves a trailing space, which a
            // response value cannot have.
            echoField(res, h.name, std.mem.trimEnd(u8, h.value, " "));
            continue;
        }
        echoField(res, h.name, h.value);
    }
    const p = res.addPush("GET", req.path) catch unreachable;
    p.headers.add(":scheme", "https") catch unreachable;
    p.headers.add(":authority", "host") catch unreachable;
}

/// Join the DATA payloads of a stream of complete frames.
fn joinData(input: []const u8, out: []u8) ![]const u8 {
    var pos: usize = 0;
    var len: usize = 0;
    while (pos < input.len) {
        const h = try frame.parseHeader(input[pos..]);
        const start = pos + h.header_len;
        const end = start + @as(usize, @intCast(h.payload_len));
        if (h.frame_type == frame.FrameType.data) {
            @memcpy(out[len..][0 .. end - start], input[start..end]);
            len += end - start;
        }
        pos = end;
    }
    return out[0..len];
}

/// Check that the handler saw the cookie lines of the request's first HEADERS
/// frame as one field, joined with "; ".
fn checkCookie(input: []const u8) !void {
    var pos: usize = 0;
    const block = while (true) {
        const h = try frame.parseHeader(input[pos..]);
        const start = pos + h.header_len;
        pos = start + @as(usize, @intCast(h.payload_len));
        if (h.frame_type == frame.FrameType.headers) break input[start..pos];
    };
    var fields: [server_types.MAX_HEADERS]qpack.Field = undefined;
    var strings: [512]u8 = undefined;
    const count = try qpack.decoder.decode(block, &fields, &strings, null);
    var joined: [1024]u8 = undefined;
    var len: usize = 0;
    var lines: usize = 0;
    for (fields[0..count]) |f| {
        if (!std.mem.eql(u8, f.name, "cookie")) continue;
        const part = try std.fmt.bufPrint(joined[len..], "{s}{s}", .{ if (lines > 0) "; " else "", f.value });
        len += part.len;
        lines += 1;
    }
    try testing.expectEqual(@min(lines, 1), seen.cookie_count);
    if (lines > 0) try testing.expectEqualStrings(joined[0..len], seen.cookie.?);
}

fn expectField(name: []const u8, value: []const u8, actual: qpack.Field) !void {
    try testing.expectEqualStrings(name, actual.name);
    try testing.expectEqualStrings(value, actual.value);
}

/// Whether the handler's push of `path` can be promised.
fn isPushablePath(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "/") and std.mem.indexOfAny(u8, path, " \t#") == null;
}

/// Check that an echoed response is PUSH_PROMISE?, HEADERS, DATA?, that the
/// push is promised when it can be, and that the fields and body are the
/// request's.
fn checkResponse(out: []const u8, body: []const u8) !void {
    var fields: [server_types.MAX_HEADERS + 1]qpack.Field = undefined;
    var strings: [2048]u8 = undefined;
    var pos: usize = 0;
    var headers = false;
    var promises: usize = 0;
    var data: []const u8 = "";
    while (pos < out.len) {
        const h = try frame.parseHeader(out[pos..]);
        const start = pos + h.header_len;
        const end = start + @as(usize, @intCast(h.payload_len));
        try testing.expect(end <= out.len);
        const payload = out[start..end];
        switch (h.frame_type) {
            frame.FrameType.push_promise => {
                try testing.expect(!headers);
                promises += 1;
                const p = try push.parsePushPromise(payload);
                try testing.expectEqual(0, p.push_id);
                const count = try qpack.decoder.decode(p.header_block, &fields, &strings, null);
                try testing.expectEqual(4, count);
                try expectField(":method", "GET", fields[0]);
                try expectField(":path", seen.path, fields[1]);
            },
            frame.FrameType.headers => {
                try testing.expect(!headers);
                headers = true;
                const count = try qpack.decoder.decode(payload, &fields, &strings, null);
                try testing.expectEqual(seen.field_count + 1, count);
                try expectField(":status", "200", fields[0]);
                for (seen.fields[0..seen.field_count], fields[1..count]) |expected, actual| {
                    try expectField(expected.name, expected.value, actual);
                }
            },
            frame.FrameType.data => {
                try testing.expect(headers and data.len == 0);
                data = payload;
            },
            else => return error.UnexpectedResponseFrame,
        }
        pos = end;
    }
    try testing.expect(headers);
    try testing.expectEqual(@intFromBool(isPushablePath(seen.path)), promises);
    try testing.expectEqualSlices(u8, body, data);
}

fn checkRequest(input: []const u8) !void {
    var conn: Conn = .{ .max_push_id = 4 };
    var out: [4096]u8 = undefined;
    seen.called = false;
    if (conn.processRequest(input, &out, echoHandler)) |n| {
        try testing.expect(seen.called);
        var joined: [64]u8 = undefined;
        const body = try joinData(input, &joined);
        try testing.expectEqualSlices(u8, body, seen.body[0..seen.body_len]);
        try checkCookie(input);
        try checkResponse(out[0..n], if (seen.head) "" else body);
    } else |err| {
        _ = connection.requestErrorCode(err);
        // A request the handler accepted can always be echoed.
        if (seen.called) return err;
    }
}

/// A field section with :method GET, :scheme https, :path / and
/// :authority "host", all from the static table.
const get_block = [_]u8{ 0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x04, 'h', 'o', 's', 't' };

const request_seeds = [_][]const u8{
    shortFrame(0x01, &get_block),
    // POST with a body in two DATA frames, a grease frame and trailers.
    shortFrame(0x01, &.{ 0x00, 0x00, 0xd4, 0xd7, 0xc1, 0x50, 0x04, 'h', 'o', 's', 't' }) ++
        shortFrame(0x00, "hello ") ++ shortFrame(0x21, "zz") ++ shortFrame(0x00, "world") ++
        shortFrame(0x01, &.{ 0x00, 0x00, 0x23, 'x', '-', 't', 0x01, '1' }),
    // Literal :path with a query, Huffman-coded :authority, content-length and
    // a regular header with a literal name.
    shortFrame(0x01, &([_]u8{ 0x00, 0x00, 0xd1, 0xd7, 0x51, 0x06, '/', 'a', '?', 'b', '=', '1' } ++
        [_]u8{ 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff } ++
        [_]u8{ 0x54, 0x01, '2', 0x23, 'x', '-', 'a', 0x03, 'b', ' ', 'c' })) ++ shortFrame(0x00, "ok"),
    // A body in several DATA frames, over 16 bytes in all.
    shortFrame(0x01, &get_block) ++ shortFrame(0x00, "0123456789abcdef") ++
        shortFrame(0x00, "0123456789abcdef") ++ shortFrame(0x00, "tail"),
    // CONNECT.
    shortFrame(0x01, &.{ 0x00, 0x00, 0xcf, 0x50, 0x08, 'h', 'o', 's', 't', ':', '4', '4', '3' }),
    // Cookie lines: unencoded, another field, Huffman-coded "host", empty.
    shortFrame(0x01, &(get_block ++ [_]u8{ 0x55, 0x03, 'a', '=', '1', 0x23, 'x', '-', 'a', 0x01, 'b' } ++
        [_]u8{ 0x55, 0x83, 0x9c, 0xe8, 0x4f, 0xc5 })),
    // Errors: DATA first, SETTINGS on a request stream, truncated frame,
    // uppercase field name.
    shortFrame(0x00, "x"),
    shortFrame(0x01, &get_block) ++ empty_settings,
    &.{ 0x01, 0x20, 0x00, 0x00 },
    shortFrame(0x01, &(get_block ++ [_]u8{ 0x23, 'X', '-', 'a', 0x00 })),
};
const request_corpus = smithCorpus(&request_seeds);

fn fuzzRequest(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try checkRequest(buf[0..len]);
}

test "fuzz: request stream" {
    try testing.fuzz({}, fuzzRequest, .{ .corpus = &request_corpus });
}

// A seed that stopped parsing would leave the fuzzer exploring errors only.
test "fuzz: valid seeds reach the handler and the settled control state" {
    for (request_seeds[0..6]) |seed| {
        seen.called = false;
        try checkRequest(seed);
        try testing.expect(seen.called);
    }
    for (control_seeds[0..4]) |seed| {
        var conn = newControlConn();
        try testing.expectEqual(seed.len, try conn.processControlBytes(seed));
    }
}
