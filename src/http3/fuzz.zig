// HTTP/3 fuzz targets.
//
// `zig build test` and `zig build fuzz` run each target on its seed inputs;
// adding `--fuzz=<N>` lets the fuzzer mutate them. QPACK and Huffman targets
// are in src/qpack/fuzz.zig.

const std = @import("std");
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

const control_seeds = [_][]const u8{
    empty_settings,
    shortFrame(0x04, &.{ 0x01, 0x50, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00 }) ++
        shortFrame(0x0d, &.{0x08}) ++ shortFrame(0x07, &.{0x04}) ++ shortFrame(0x03, &.{0x01}),
    // PRIORITY_UPDATE (type 0xf0700) for streams 0 and 4.
    empty_settings ++ [_]u8{ 0x80, 0x0f, 0x07, 0x00, 0x07, 0x00 } ++ "u=1, i" ++
        [_]u8{ 0x80, 0x0f, 0x07, 0x00, 0x04, 0x04 } ++ "u=7",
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
// Request stream
// ----------------------------------------------------------------------------

/// What the last request handler saw. Handlers take no context argument.
var seen: struct {
    called: bool,
    body: [64]u8,
    body_len: usize,
} = undefined;

/// Echo the request into the response and a push promise.
fn echoHandler(req: *const Request, res: *Response) void {
    seen.called = true;
    seen.body_len = req.body.len;
    @memcpy(seen.body[0..req.body.len], req.body);

    res.body = req.body;
    res.headers.add("x-method", req.method) catch unreachable;
    res.headers.add("x-path", req.path) catch unreachable;
    res.headers.add("x-query", req.query) catch unreachable;
    for (req.headers.items()) |h| {
        // `te: trailers` is valid in a request but not in a response.
        if (std.mem.eql(u8, h.name, "te")) continue;
        res.headers.add(h.name, h.value) catch break;
    }
    _ = res.addPush("GET", req.path) catch unreachable;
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

/// Check that an echoed response is PUSH_PROMISE*, HEADERS, DATA? and that it
/// carries the request body.
fn checkResponse(out: []const u8, body: []const u8) !void {
    var fields: [server_types.MAX_HEADERS + 1]qpack.Field = undefined;
    var strings: [2048]u8 = undefined;
    var pos: usize = 0;
    var headers = false;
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
                const p = try push.parsePushPromise(payload);
                _ = try qpack.decoder.decode(p.header_block, &fields, &strings, null);
            },
            frame.FrameType.headers => {
                try testing.expect(!headers);
                headers = true;
                const count = try qpack.decoder.decode(payload, &fields, &strings, null);
                try testing.expect(count >= 4);
                try testing.expectEqualStrings(":status", fields[0].name);
                try testing.expectEqualStrings("200", fields[0].value);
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
        try checkResponse(out[0..n], body);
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
    // CONNECT.
    shortFrame(0x01, &.{ 0x00, 0x00, 0xcf, 0x50, 0x08, 'h', 'o', 's', 't', ':', '4', '4', '3' }),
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
    for (request_seeds[0..4]) |seed| {
        seen.called = false;
        try checkRequest(seed);
        try testing.expect(seen.called);
    }
    for (control_seeds[0..3]) |seed| {
        var conn = newControlConn();
        try testing.expectEqual(seed.len, try conn.processControlBytes(seed));
    }
}
