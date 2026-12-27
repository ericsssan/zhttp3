// HTTP/3 error codes — RFC 9114 §8.1
//
// These are the application error codes an HTTP/3 endpoint puts in QUIC
// CONNECTION_CLOSE, RESET_STREAM and STOP_SENDING frames. The enum is
// non-exhaustive because a peer may send codes this list doesn't name
// (including GREASE values, 0x1f * N + 0x21), and unknown codes must not be
// treated as errors in themselves — RFC 9114 §8.1, §9.
//
// See `connection.controlAction`, `connection.requestAction`,
// `connection.uniStreamAction` and `connection.encoderStreamAction`.

pub const H3Error = enum(u64) {
    no_error = 0x0100,
    general_protocol_error = 0x0101,
    internal_error = 0x0102,
    stream_creation_error = 0x0103,
    closed_critical_stream = 0x0104,
    frame_unexpected = 0x0105,
    frame_error = 0x0106,
    excessive_load = 0x0107,
    id_error = 0x0108,
    settings_error = 0x0109,
    missing_settings = 0x010a,
    request_rejected = 0x010b,
    request_cancelled = 0x010c,
    request_incomplete = 0x010d,
    message_error = 0x010e,
    connect_error = 0x010f,
    version_fallback = 0x0110,
    _,

    /// RFC 9204 §6. QPACK constants have no tag name. Log the integer value
    /// or use `std.enums.tagName`, which returns null for these codes.
    pub const qpack_decompression_failed: H3Error = @fromBackingInt(@intCast(0x0200));
    pub const qpack_encoder_stream_error: H3Error = @fromBackingInt(@intCast(0x0201));
    pub const qpack_decoder_stream_error: H3Error = @fromBackingInt(@intCast(0x0202));
};

test "H3Error: wire values match RFC 9114 §8.1" {
    const std = @import("std");
    try std.testing.expectEqual(@as(u64, 0x0100), @backingInt(H3Error.no_error));
    try std.testing.expectEqual(@as(u64, 0x0105), @backingInt(H3Error.frame_unexpected));
    try std.testing.expectEqual(@as(u64, 0x0106), @backingInt(H3Error.frame_error));
    try std.testing.expectEqual(@as(u64, 0x0108), @backingInt(H3Error.id_error));
    try std.testing.expectEqual(@as(u64, 0x0109), @backingInt(H3Error.settings_error));
    try std.testing.expectEqual(@as(u64, 0x010a), @backingInt(H3Error.missing_settings));
    try std.testing.expectEqual(@as(u64, 0x0110), @backingInt(H3Error.version_fallback));
}
