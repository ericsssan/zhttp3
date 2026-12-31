// HTTP/3 connection state — RFC 9114
//
// Connection wires together all layers of the stack:
//
//   QPACK encode/decode  (static-only; dynamic table is future work)
//   Control stream       SETTINGS exchange, MAX_PUSH_ID, GOAWAY processing
//   Peer uni streams     stream type dispatch and critical-stream rules
//   Request streams      HEADERS+DATA → Request → handler → response wire bytes
//   Server push          PUSH_PROMISE frames + push stream opening
//   Shutdown             GOAWAY state machine
//
// Usage: always access through a pointer after init() — the Connection holds
// request-scratch slices that must not be invalidated by a copy.
//
// Named imports required in build.zig:
//   "qpack"        → src/qpack/root.zig module
//   "server_types" → src/server/types.zig module

const std = @import("std");
const builtin = @import("builtin");
const authority_mod = @import("authority.zig");
const frame = @import("frame.zig");
const settings_mod = @import("settings.zig");
const stream_mod = @import("stream.zig");
const push_mod = @import("push.zig");
const shutdown_mod = @import("shutdown.zig");
const varint = @import("varint.zig");
const error_code = @import("error_code.zig");

const qpack = @import("qpack");
const qpack_enc = qpack.encoder;
const qpack_dec = qpack.decoder;
const QpackField = qpack.Field;

const server_types = @import("server_types");
const Request = server_types.Request;
const Priority = server_types.Priority;
const Response = server_types.Response;
const Handler = server_types.Handler;
const PushPromise = server_types.PushPromise;

const Settings = settings_mod.Settings;
const Shutdown = shutdown_mod.Shutdown;
const H3Error = error_code.H3Error;

// ----------------------------------------------------------------------------
// Config and Error
// ----------------------------------------------------------------------------

/// Compile-time configuration — all buffer sizes fixed, no heap allocation.
pub const Config = struct {
    /// Maximum decoded field count per header or trailer section, including
    /// pseudo-header fields. At most `max_header_fields_limit`.
    max_header_fields: usize = 64,
    /// Scratch buffer size for QPACK Huffman-decoded strings (per field section).
    max_header_string_buf: usize = 4096,
    /// Largest encoded QPACK header block, the payload of the request's first
    /// HEADERS frame, that `processRequest` accepts. A larger one fails with
    /// `error.HeaderBlockTooLarge` when `processRequest` runs after FIN.
    /// See `processRequest` for the caller's pre-FIN buffer limit.
    /// The Connection's buffer for joined cookie lines grows with this,
    /// `max_header_string_buf` and twice `max_header_fields`.
    max_request_header_block: usize = 16 * 1024,
    /// Largest request body, summed over every DATA frame, that
    /// `processRequest` accepts; a larger one fails with `error.BodyTooLarge`.
    /// A body split across several DATA frames is joined in a scratch buffer
    /// of this size held in the Connection, so this is also its memory cost.
    max_request_body_size: usize = 64 * 1024,
    /// Largest number of request-stream bytes `processRequest` reads and
    /// discards: the payloads of unknown or reserved frame types and of the
    /// trailer section, plus the type and length fields of every frame except
    /// the first HEADERS frame. Over this, `error.SkippedFramesTooLarge`.
    ///
    /// DATA frame headers count here as well (2 bytes or more each), so the
    /// number of DATA frames per request is bounded: a body sent as 1-byte
    /// DATA frames fails at about max_request_skipped_size / 2 bytes (8 KiB
    /// with the defaults). Raise this if clients send many small frames.
    max_request_skipped_size: usize = 16 * 1024,
    /// Send a reserved SETTINGS parameter and control-stream frame (RFC 9114
    /// §7.2.4.1 and §7.2.8).
    grease: bool = true,
};

/// Upper bound for `Config.max_header_fields`: every regular field of a request
/// must fit in `server_types.Headers` (MAX_HEADERS entries), plus the four
/// request pseudo-header fields (:method, :scheme, :authority, :path).
pub const max_header_fields_limit = server_types.MAX_HEADERS + 4;

/// Field lines in an encoded response HEADERS block: :status plus up to
/// MAX_HEADERS regular fields from `Response.headers`.
const max_response_fields = server_types.MAX_HEADERS + 1;

/// Field lines in an encoded PUSH_PROMISE header block: :method and :path plus
/// up to MAX_HEADERS regular fields from `PushPromise.headers`.
const max_push_promise_fields = server_types.MAX_HEADERS + 2;

pub const Error = error{
    /// Input buffer is truncated or payload is incomplete.
    Incomplete,
    /// The request's HEADERS frame declares a header block longer than
    /// Config.max_request_header_block. The caller may respond 431 (Request
    /// Header Fields Too Large) or reset the stream — RFC 9114 §4.2.2.
    HeaderBlockTooLarge,
    /// The request body is larger than Config.max_request_body_size. The
    /// caller may respond 413 (Content Too Large) or reset the stream with
    /// H3_REQUEST_REJECTED or H3_EXCESSIVE_LOAD — RFC 9114 §8.1.
    BodyTooLarge,
    /// The unknown frames, trailers and frame headers on a request stream add
    /// up to more than Config.max_request_skipped_size. Close the
    /// connection with H3_EXCESSIVE_LOAD — RFC 9114 §10.5.
    SkippedFramesTooLarge,
    /// A decoded request header or trailer section is larger than our advertised
    /// SETTINGS_MAX_FIELD_SECTION_SIZE, measured as in RFC 9114 §4.2.2 (name +
    /// value + 32 per field). The caller may respond 431 (Request Header
    /// Fields Too Large) or reset the stream.
    HeaderSectionTooLarge,
    /// A response or PUSH_PROMISE header section would exceed the peer's
    /// SETTINGS_MAX_FIELD_SECTION_SIZE, so it is not sent (RFC 9114 §4.2.2).
    /// For a response, requestErrorCode maps this to H3_INTERNAL_ERROR.
    PeerFieldSectionTooLarge,
    /// The handler's status or header fields would make the response malformed
    /// (RFC 9114 §4.1.2), so it is not sent. requestErrorCode maps this to
    /// H3_INTERNAL_ERROR.
    InvalidResponse,
    /// A PushPromise would make a malformed promised request (RFC 9114 §4.1.2),
    /// so buildPushPromise does not write it.
    InvalidPushPromise,
    /// Output buffer is too small.
    BufferTooSmall,
    /// A varint value is out of range.
    Overflow,
    /// Expected a different frame type. On the control stream: a frame type
    /// that is not allowed there (H3_FRAME_UNEXPECTED).
    UnexpectedFrame,
    /// QPACK decoding of request headers or trailers failed.
    InvalidHeaders,
    /// A request field section exceeds the field count or Huffman scratch
    /// capacity, or its regular headers exceed server_types.MAX_HEADERS.
    /// The caller may respond 431 or reset the stream — RFC 9114 §4.2.2.
    TooManyHeaders,
    /// Peer sent SETTINGS twice on the control stream (H3_FRAME_UNEXPECTED).
    DuplicateSettings,
    /// Non-SETTINGS frame arrived before the peer's first SETTINGS frame
    /// (H3_MISSING_SETTINGS).
    MissingSettings,
    /// A control frame payload was malformed (H3_FRAME_ERROR), or
    /// processRequest found malformed request semantics (H3_MESSAGE_ERROR).
    InvalidFrame,
    /// A SETTINGS frame repeated an identifier or used one reserved from
    /// HTTP/2 (H3_SETTINGS_ERROR).
    InvalidSettings,
    /// A push ID or stream ID broke an ordering or range rule: a decreasing
    /// MAX_PUSH_ID, an increasing GOAWAY ID, or a CANCEL_PUSH for a push ID
    /// never promised (H3_ID_ERROR).
    InvalidId,
    /// A SETTINGS frame announced a payload longer than
    /// `max_settings_payload_len` (H3_EXCESSIVE_LOAD).
    SettingsTooLarge,
    /// The client has not issued MAX_PUSH_ID or the push ID limit is exhausted.
    PushNotAllowed,
    /// Shutdown state machine rejected the operation.
    ShutdownError,
    /// The request stream is at or above the GOAWAY ID (H3_REQUEST_REJECTED).
    RequestRejected,
};

/// Size of a field section as RFC 9114 §4.2.2 defines it: the length of each
/// name and value plus 32 bytes of overhead per field. Saturates at u64 max.
pub fn fieldSectionSize(fields: []const QpackField) u64 {
    var total: u64 = 0;
    for (fields) |f| {
        const n = @as(u64, f.name.len) + @as(u64, f.value.len) + 32;
        total = std.math.add(u64, total, n) catch return std.math.maxInt(u64);
    }
    return total;
}

/// Errors `processControlBytes` can return. Every one is a connection error:
/// see `controlAction`.
pub const ControlError = error{
    MissingSettings,
    DuplicateSettings,
    UnexpectedFrame,
    InvalidFrame,
    InvalidSettings,
    InvalidId,
    SettingsTooLarge,
    PriorityUpdateTooLarge,
};

/// Largest request PRIORITY_UPDATE payload buffered by the control parser.
pub const max_priority_update_payload_len: u64 = 16 * 1024;

/// Number of distinct request streams whose last update can be retained.
pub const max_request_priority_updates = 16;

const RequestPriorityUpdate = struct {
    stream_id: u64,
    priority: Priority,
};

/// Largest SETTINGS payload accepted from the peer. A SETTINGS frame must be
/// held whole before it is decoded, so its size is bounded; a larger one is
/// rejected from its header with H3_EXCESSIVE_LOAD. Each setting takes at most
/// 16 bytes, so this allows over a thousand.
pub const max_settings_payload_len: u64 = 16 * 1024;

/// Largest GOAWAY, CANCEL_PUSH or MAX_PUSH_ID payload: one varint, at most 8
/// bytes (RFC 9000 §16).
const max_single_varint_payload_len: u64 = 8;

/// The HTTP/3 error code to close the connection with after
/// `processControlBytes` returns `err` — RFC 9114 §6.2.1, §7.
pub fn controlErrorCode(err: ControlError) H3Error {
    return switch (err) {
        error.MissingSettings => .missing_settings,
        error.DuplicateSettings, error.UnexpectedFrame => .frame_unexpected,
        error.InvalidFrame => .frame_error,
        error.InvalidSettings => .settings_error,
        error.InvalidId => .id_error,
        error.SettingsTooLarge, error.PriorityUpdateTooLarge => .excessive_load,
    };
}

/// State of one unidirectional stream opened by the peer. Keep one, starting
/// as `.{}`, for each such stream and pass it to `processUniStream` and
/// `uniStreamClosed`.
pub const UniStream = struct {
    /// The accepted stream type, or `.pending` until the type varint is complete.
    kind: Kind = .pending,

    pub const Kind = enum {
        /// The stream type has not fully arrived.
        pending,
        control,
        qpack_encoder,
        qpack_decoder,
        /// An unknown or reserved type. Its data is discarded. The transport
        /// may also send STOP_SENDING with H3_STREAM_CREATION_ERROR.
        ignored,
    };
};

/// Errors `processUniStream` and `uniStreamClosed` can return. Every one is a
/// connection error: see `uniStreamAction`.
pub const UniStreamError = ControlError || error{
    /// The peer opened a second control, QPACK encoder or QPACK decoder
    /// stream, or a push stream.
    StreamCreation,
    /// The peer closed or reset its control or QPACK stream.
    ClosedCriticalStream,
};

/// The action to take after `processUniStream` or `uniStreamClosed` returns
/// `err`.
pub fn uniStreamAction(err: UniStreamError) Action {
    return .{ .close_connection = switch (err) {
        error.StreamCreation => .stream_creation_error,
        error.ClosedCriticalStream => .closed_critical_stream,
        else => |e| controlErrorCode(e),
    } };
}

/// What the transport does about a failure — RFC 9114 §8.
pub const Action = union(enum) {
    /// Connection error: send CONNECTION_CLOSE with this code.
    close_connection: H3Error,
    /// Stream error: abort the request stream with this code (RESET_STREAM
    /// and STOP_SENDING).
    reset_stream: H3Error,
};

/// The action to take after `processControlBytes` returns `err`.
pub fn controlAction(err: ControlError) Action {
    return .{ .close_connection = controlErrorCode(err) };
}

/// The action to take after `processRequest` or `requestStarted` returns
/// `err`. `in_buf` is the request stream passed to `processRequest`. It is
/// read only for `error.Incomplete`: a frame cut off at FIN closes the
/// connection with H3_FRAME_ERROR (RFC 9114 §7.1), and a stream that ends
/// without HEADERS is reset with H3_REQUEST_INCOMPLETE (§4.1). For the other
/// errors it may be empty.
///
/// Where an HTTP 431 or 413 response fits (header and body limits), the
/// caller can send one in place of the reset.
pub fn requestAction(err: Error, in_buf: []const u8) Action {
    return switch (err) {
        error.InvalidHeaders,
        error.UnexpectedFrame,
        error.SkippedFramesTooLarge,
        => .{ .close_connection = requestErrorCode(err) },
        error.Incomplete => if (endsInsideFrame(in_buf))
            .{ .close_connection = .frame_error }
        else
            .{ .reset_stream = requestErrorCode(err) },
        else => .{ .reset_stream = requestErrorCode(err) },
    };
}

/// The action to take after `qpack.encoder_stream.processBytes` or
/// `processInstruction` returns `err` (RFC 9204 §6), or null for
/// `error.Incomplete`: keep the bytes and call again when more arrive.
/// `scratch` must be at least the table's maximum capacity, as those functions
/// require. `OutOfSlots` is a limit of the local table, so it closes the
/// connection with H3_INTERNAL_ERROR.
pub fn encoderStreamAction(err: qpack.encoder_stream.Error) ?Action {
    return switch (err) {
        error.Incomplete => null,
        error.Overflow,
        error.InvalidCode,
        error.EosInValue,
        error.BufferTooSmall,
        error.InvalidIndex,
        error.InvalidCapacity,
        error.EntryTooLarge,
        error.StringTooLarge,
        => .{ .close_connection = H3Error.qpack_encoder_stream_error },
        error.OutOfSlots => .{ .close_connection = .internal_error },
    };
}

/// True if `buf` ends partway through a frame header or payload.
fn endsInsideFrame(buf: []const u8) bool {
    var pos: usize = 0;
    while (pos < buf.len) {
        const hdr = frame.parseHeader(buf[pos..]) catch return true;
        pos = payloadEnd(buf.len, pos + hdr.header_len, hdr.payload_len) orelse return true;
    }
    return false;
}

/// Maps an error from `processRequest` after FIN. `requestAction` also says
/// whether it is a stream or a connection error. InvalidFrame is a stream
/// error (H3_MESSAGE_ERROR). InvalidHeaders (QPACK_DECOMPRESSION_FAILED) and
/// UnexpectedFrame (H3_FRAME_UNEXPECTED) are connection errors. For header
/// and body limits, use an HTTP 431 or 413 response or a stream reset with
/// H3_EXCESSIVE_LOAD. For SkippedFramesTooLarge, close the connection with
/// H3_EXCESSIVE_LOAD. Incomplete maps to H3_REQUEST_INCOMPLETE and also
/// covers a frame cut off at FIN, which is a connection error of type
/// H3_FRAME_ERROR (RFC 9114 §7.1); `requestAction` tells the two apart.
/// QPACK codes have no tag name. Log the integer value or use
/// `std.enums.tagName`, which returns null for these codes.
pub fn requestErrorCode(err: Error) H3Error {
    return switch (err) {
        error.InvalidFrame => .message_error,
        error.InvalidHeaders => H3Error.qpack_decompression_failed,
        error.UnexpectedFrame => .frame_unexpected,
        error.Incomplete => .request_incomplete,
        error.RequestRejected => .request_rejected,
        error.HeaderBlockTooLarge,
        error.HeaderSectionTooLarge,
        error.TooManyHeaders,
        error.BodyTooLarge,
        error.SkippedFramesTooLarge,
        => .excessive_load,
        error.PeerFieldSectionTooLarge, error.InvalidResponse, error.BufferTooSmall => .internal_error,
        else => .internal_error,
    };
}

/// `cookie_buf` holds the joined value when there are several cookie field
/// lines. The returned request borrows it.
fn buildRequest(fields: []const QpackField, body: []const u8, cookie_buf: []u8) Error!Request {
    const Pseudo = enum { method, path, scheme, authority };
    var method: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    var req: Request = .{ .method = "", .path = "", .query = "", .headers = .{}, .body = body };
    var content_length: ?u64 = null;
    // The cookie entry in req.headers, and the length used in cookie_buf (0
    // until a second line is joined).
    var cookie: ?*server_types.HeaderField = null;
    var cookie_len: usize = 0;

    for (fields) |field| {
        try validateFieldValue(field.value);
        if (std.mem.startsWith(u8, field.name, ":")) {
            if (req.headers.len != 0) return error.InvalidFrame;
            const pseudo = std.meta.stringToEnum(Pseudo, field.name[1..]) orelse return error.InvalidFrame;
            const slot = switch (pseudo) {
                .method => &method,
                .path => &path,
                .scheme => &req.scheme,
                .authority => &req.authority,
            };
            if (slot.* != null) return error.InvalidFrame;
            slot.* = field.value;
        } else {
            try validateRegularField(field, .headers);
            if (std.mem.eql(u8, field.name, "content-length")) {
                // RFC 9110 §8.6 allows rejecting duplicate values, even if identical.
                if (content_length != null) return error.InvalidFrame;
                content_length = parseContentLength(field.value) orelse return error.InvalidFrame;
            }
            const is_cookie = std.mem.eql(u8, field.name, "cookie");
            if (is_cookie) if (cookie) |joined| {
                // RFC 9114 §4.2.1: join cookie field lines with "; ".
                if (cookie_len == 0) {
                    @memcpy(cookie_buf[0..joined.value.len], joined.value);
                    cookie_len = joined.value.len;
                }
                for ([_][]const u8{ "; ", field.value }) |part| {
                    @memcpy(cookie_buf[cookie_len..][0..part.len], part);
                    cookie_len += part.len;
                }
                joined.value = cookie_buf[0..cookie_len];
                continue;
            };
            try req.headers.add(field.name, field.value);
            if (is_cookie) cookie = &req.headers.fields[req.headers.len - 1];
        }
    }

    req.method = method orelse return error.InvalidFrame;
    if (!isToken(req.method)) return error.InvalidFrame;
    if (std.mem.eql(u8, req.method, "CONNECT")) {
        const authority = req.authority orelse return error.InvalidFrame;
        if (req.scheme != null or path != null) return error.InvalidFrame;
        // RFC 9110 §9.3.6: CONNECT has no default port, and an invalid one is
        // refused. No TCP service can be reached on port 0.
        const target = authority_mod.parse(authority) orelse return error.InvalidFrame;
        if ((target.port orelse 0) == 0) return error.InvalidFrame;
        // CONNECT DATA carries tunnel bytes rather than content (RFC 9114 §4.4).
        return req;
    }

    const scheme = req.scheme orelse return error.InvalidFrame;
    if (!isScheme(scheme)) return error.InvalidFrame;
    const target = path orelse return error.InvalidFrame;
    if (target.len == 0 or std.mem.indexOfAny(u8, target, " \t#") != null) return error.InvalidFrame;
    // RFC 9114 §4.3.1: a path that starts with "/", or "*" for OPTIONS.
    if (target[0] != '/' and !(std.mem.eql(u8, target, "*") and std.mem.eql(u8, req.method, "OPTIONS")))
        return error.InvalidFrame;
    if (req.authority) |authority| {
        if (std.mem.indexOfAny(u8, authority, authority_mod.invalid_chars) != null) return error.InvalidFrame;
    }

    if (isHttpScheme(scheme)) {
        for (req.headers.items()) |field| {
            if (!std.mem.eql(u8, field.name, "host")) continue;
            if (req.authority) |authority| {
                if (!std.mem.eql(u8, authority, field.value)) return error.InvalidFrame;
            } else {
                req.authority = field.value;
            }
        }
        const authority = req.authority orelse return error.InvalidFrame;
        if (authority_mod.parse(authority) == null) return error.InvalidFrame;
    }

    if (std.mem.indexOfScalar(u8, target, '?')) |q| {
        req.path = target[0..q];
        req.query = target[q + 1 ..];
    } else {
        req.path = target;
    }
    if (content_length) |length| {
        if (length != body.len) return error.InvalidFrame;
    }
    return req;
}

fn isHttpScheme(scheme: []const u8) bool {
    return std.ascii.eqlIgnoreCase(scheme, "http") or std.ascii.eqlIgnoreCase(scheme, "https");
}

/// A Content-Length value: decimal digits that fit a u64 (RFC 9110 §8.6).
fn parseContentLength(value: []const u8) ?u64 {
    for (value) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    return std.fmt.parseInt(u64, value, 10) catch null;
}

/// A method is a token (RFC 9110 §§5.6.2, 9.1).
fn isToken(value: []const u8) bool {
    for (value) |c| {
        if (!isTokenChar(c)) return false;
    }
    return value.len > 0;
}

fn isTokenChar(c: u8) bool {
    return switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

/// RFC 3986 §3.1: a letter, then letters, digits, "+", "-" or ".".
fn isScheme(value: []const u8) bool {
    if (value.len == 0 or !std.ascii.isAlphabetic(value[0])) return false;
    for (value[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "+-.", c) == null) return false;
    }
    return true;
}

fn validateFieldValue(value: []const u8) Error!void {
    if (std.mem.trim(u8, value, " \t").len != value.len) return error.InvalidFrame;
    // RFC 9114 §10.3: only characters in RFC 9110's field-content are valid.
    for (value) |c| {
        if (c != '\t' and std.ascii.isControl(c)) return error.InvalidFrame;
    }
}

/// `headers` and `trailers` are request sections; `response` is a response
/// header section.
fn validateRegularField(field: QpackField, section: enum { headers, trailers, response }) Error!void {
    if (field.name.len == 0) return error.InvalidFrame;
    for (field.name) |c| {
        if (!isTokenChar(c) or std.ascii.isUpper(c)) return error.InvalidFrame;
    }

    const forbidden = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };
    for (forbidden) |name| {
        if (std.mem.eql(u8, field.name, name)) return error.InvalidFrame;
    }
    if (std.mem.eql(u8, field.name, "te") and
        (section != .headers or !std.mem.eql(u8, field.value, "trailers")))
        return error.InvalidFrame;
}

/// The status, fields and content of a final response to a `method` request —
/// RFC 9114 §4.1, §4.2, §4.3.2 and RFC 9110 §§8.6, 9.3, 15.
/// An interim (1xx) status is refused because no final response would follow
/// it, and HTTP/3 has no 101 (§4.5).
fn validateResponse(res: *const Response, method: []const u8) Error!void {
    if (res.status < 200 or res.status > 599) return error.InvalidResponse;
    // `len` and `push_count` are public fields a handler can set directly.
    // Check them before items() and pushes(), whose asserts ReleaseFast would
    // turn into optimizer hints.
    if (res.headers.len > server_types.MAX_HEADERS) return error.BufferTooSmall;
    if (res.push_count > server_types.MAX_PUSH_PROMISES) return error.BufferTooSmall;
    var content_length: ?u64 = null;
    for (res.headers.items()) |h| {
        validateFieldValue(h.value) catch return error.InvalidResponse;
        validateRegularField(.{ .name = h.name, .value = h.value }, .response) catch
            return error.InvalidResponse;
        if (std.mem.eql(u8, h.name, "content-length")) {
            if (content_length != null) return error.InvalidResponse;
            content_length = parseContentLength(h.value) orelse return error.InvalidResponse;
        }
    }

    // A 2xx reply to CONNECT starts a tunnel: DATA carries tunnel bytes, and
    // Content-Length is not allowed (RFC 9110 §9.3.6).
    if (std.mem.eql(u8, method, "CONNECT") and res.status < 300) {
        if (content_length != null) return error.InvalidResponse;
        return;
    }
    if (res.status == 204 and content_length != null) return error.InvalidResponse;
    // Replies to HEAD and 304 responses have no content, but their
    // Content-Length describes the content a GET would get.
    // A GET answered with 205 has no content either, so that length is 0
    // even for HEAD (RFC 9110 §§8.6, 15.3.6).
    const describes_get = res.status == 304 or
        (std.mem.eql(u8, method, "HEAD") and res.status != 205);
    if ((describes_get or res.status == 204 or res.status == 205) and res.body.len != 0)
        return error.InvalidResponse;
    if (content_length) |length| {
        if (!describes_get and length != res.body.len) return error.InvalidResponse;
    }
}

/// The request a PUSH_PROMISE carries — RFC 9114 §4.2, §4.3.1, §4.6.
/// `:scheme` and `:authority` have no PushPromise member, so they are carried
/// in `headers`, ahead of the regular fields.
fn validatePushPromise(p: *const PushPromise) Error!void {
    // A promised request is safe and cacheable (§4.6).
    if (!std.mem.eql(u8, p.method, "GET") and !std.mem.eql(u8, p.method, "HEAD"))
        return error.InvalidPushPromise;
    validateFieldValue(p.path) catch return error.InvalidPushPromise;
    if (std.mem.indexOfAny(u8, p.path, " \t#") != null) return error.InvalidPushPromise;
    if (!std.mem.startsWith(u8, p.path, "/")) return error.InvalidPushPromise;

    // See validateResponse: `len` is public, so check it before items().
    if (p.headers.len > server_types.MAX_HEADERS) return error.BufferTooSmall;
    var scheme: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var content_length = false;
    var regular = false;
    for (p.headers.items()) |h| {
        validateFieldValue(h.value) catch return error.InvalidPushPromise;
        if (std.mem.startsWith(u8, h.name, ":")) {
            const slot = if (std.mem.eql(u8, h.name, ":scheme"))
                &scheme
            else if (std.mem.eql(u8, h.name, ":authority"))
                &authority
            else
                return error.InvalidPushPromise;
            if (regular or slot.* != null) return error.InvalidPushPromise;
            slot.* = h.value;
        } else {
            regular = true;
            validateRegularField(.{ .name = h.name, .value = h.value }, .headers) catch
                return error.InvalidPushPromise;
            // A Host field must agree with :authority (§4.3.1). Pseudo-headers
            // come first, and a promise without :authority is refused below.
            if (authority) |a| {
                if (std.mem.eql(u8, h.name, "host") and !std.mem.eql(u8, h.value, a))
                    return error.InvalidPushPromise;
            }
            // A promised request has no content (§4.6).
            if (std.mem.eql(u8, h.name, "content-length")) {
                if (content_length or parseContentLength(h.value) != @as(u64, 0))
                    return error.InvalidPushPromise;
                content_length = true;
            }
        }
    }
    const s = scheme orelse return error.InvalidPushPromise;
    if (!isScheme(s)) return error.InvalidPushPromise;
    // The server must name the authority it is pushing for (§4.6).
    const a = authority orelse return error.InvalidPushPromise;
    // Only http and https are known to be a host and port without userinfo
    // (§4.3.1).
    if (isHttpScheme(s)) {
        if (authority_mod.parse(a) == null) return error.InvalidPushPromise;
    } else if (a.len == 0 or std.mem.indexOfAny(u8, a, authority_mod.invalid_chars) != null) {
        return error.InvalidPushPromise;
    }
}

/// End offset of a frame payload that starts at `payload_start` in a buffer of
/// `buf_len` bytes, or null if the payload extends past the end of the buffer.
///
/// `payload_len` comes off the wire (up to 2^62-1), so it is compared against
/// the remaining bytes before being cast to usize or added; on 32-bit targets
/// a direct @intCast would panic.
fn payloadEnd(buf_len: usize, payload_start: usize, payload_len: u64) ?usize {
    if (payload_start > buf_len) return null;
    if (payload_len > buf_len - payload_start) return null;
    return payload_start + @as(usize, @intCast(payload_len));
}

/// Frame types a client must not send on a request stream; receiving one is
/// a connection error of type H3_FRAME_UNEXPECTED — RFC 9114 §7.2.
fn isForbiddenOnRequestStream(frame_type: u64) bool {
    return switch (frame_type) {
        // Control-stream frames — §7.2.3, §7.2.4, §7.2.6, §7.2.7.
        frame.FrameType.cancel_push,
        frame.FrameType.settings,
        frame.FrameType.goaway,
        frame.FrameType.max_push_id,
        // RFC 9218 §7.2 restricts both variants to the client control stream.
        frame.FrameType.priority_update_request,
        frame.FrameType.priority_update_push,
        // Only a server sends PUSH_PROMISE — §7.2.5.
        frame.FrameType.push_promise,
        // Reserved from HTTP/2 — §7.2.8.
        0x02, // PRIORITY
        0x06, // PING
        0x08, // WINDOW_UPDATE
        0x09, // CONTINUATION
        => true,
        else => false,
    };
}

// ----------------------------------------------------------------------------
// Connection
// ----------------------------------------------------------------------------

pub fn Connection(comptime cfg: Config) type {
    if (cfg.max_header_fields > max_header_fields_limit) {
        @compileError(std.fmt.comptimePrint(
            "Config.max_header_fields ({d}) exceeds max_header_fields_limit ({d})",
            .{ cfg.max_header_fields, max_header_fields_limit },
        ));
    }
    return struct {
        const Self = @This();

        // ---- Settings -------------------------------------------------------

        /// Settings we advertise to the peer (sent in our SETTINGS frame).
        local_settings: Settings = .{},
        /// Settings received from the peer.
        peer_settings: Settings = .{},
        /// True once we have processed the peer's SETTINGS frame.
        peer_settings_received: bool = false,

        // ---- Shutdown -------------------------------------------------------

        shutdown: Shutdown = .{},

        // ---- Server push ----------------------------------------------------

        /// Next push ID to allocate (server-side counter).
        next_push_id: u64 = 0,
        /// Highest push ID allowed by the client's MAX_PUSH_ID frame.
        /// null = client has not sent MAX_PUSH_ID; no pushes permitted.
        max_push_id: ?u64 = null,
        /// ID carried by the last GOAWAY received from the peer (a push ID,
        /// since the peer is a client). null = no GOAWAY received.
        peer_goaway_id: ?u64 = null,

        // ---- Peer control stream --------------------------------------------

        /// Payload bytes of an unknown control frame still to be skipped.
        /// Unknown payloads are discarded as they arrive, so the caller never
        /// has to buffer one whole.
        control_skip_remaining: u64 = 0,
        /// First error `processControlBytes` returned. The connection has to
        /// close, so every later call returns it and applies nothing.
        control_error: ?ControlError = null,

        // ---- Peer unidirectional streams ------------------------------------

        /// Set once the peer has opened each critical stream.
        peer_control_stream: bool = false,
        peer_qpack_encoder_stream: bool = false,
        peer_qpack_decoder_stream: bool = false,
        /// First error `processUniStream` or `uniStreamClosed` returned.
        uni_stream_error: ?UniStreamError = null,

        /// Optional cumulative client-initiated bidirectional stream limit
        /// advertised by the transport. Update this when that limit increases.
        max_client_request_streams: ?u64 = null,

        /// Most recently updated entries are last, including for streams that
        /// have yet to open. The oldest entry is evicted when space runs out.
        request_priority_updates: [max_request_priority_updates]RequestPriorityUpdate = undefined,
        request_priority_update_count: usize = 0,

        // ---- Per-request decode scratch -------------------------------------
        // Reused across requests (single-threaded model).

        req_fields: [cfg.max_header_fields]QpackField = undefined,
        req_strings: [cfg.max_header_string_buf]u8 = undefined,
        /// Joined request body when it spans more than one non-empty DATA
        /// frame. A body in a single frame is passed as a slice of the input.
        req_body: [cfg.max_request_body_size]u8 = undefined,
        /// Joined cookie value when a request has several cookie field lines.
        /// Unencoded values fit in the header block, Huffman-decoded ones in
        /// `req_strings`, and each line adds at most one "; ".
        req_cookie: [cfg.max_request_header_block + cfg.max_header_string_buf + 2 * cfg.max_header_fields]u8 = undefined,

        // ---- Lifecycle ------------------------------------------------------

        /// Set local settings. Call once before using the connection.
        /// (Default construction with `.{}` is also valid for zero-config use.)
        /// Leave `qpack_max_table_capacity` and `qpack_blocked_streams` at
        /// zero for this static-only connection. The caller supplies these
        /// values and `init` stores them as given.
        pub fn init(self: *Self, local_settings: Settings) void {
            self.local_settings = local_settings;
        }

        // ---- Control stream -------------------------------------------------

        /// Produce the bytes to send when opening the server's control stream.
        ///
        /// Wire format: stream_type(0x00) | SETTINGS frame | optional GREASE frame
        ///
        /// The caller sends these bytes on a freshly opened unidirectional QUIC
        /// stream before any other frames. Build the opening once and retain
        /// its bytes until the entire opening has been sent.
        pub fn buildControlStreamOpening(self: *const Self, buf: []u8) Error!usize {
            // Inline the stream opening rather than delegating, to keep the
            // error set narrow (stream_mod.Error includes DuplicateSetting
            // which cannot be returned from a write operation).
            var pos: usize = 0;
            pos += varint.encode(buf[pos..], stream_mod.StreamType.control) catch return error.BufferTooSmall;
            if (cfg.grease) {
                // Use the first reserved value when threaded IO is unavailable.
                var indices: [2]u8 = undefined;
                switch (builtin.os.tag) {
                    .linux, .windows, .macos, .freebsd, .netbsd, .openbsd, .dragonfly, .wasi, .haiku => {
                        std.Io.Threaded.global_single_threaded.io().random(&indices);
                    },
                    else => indices = .{ 0, 0 },
                }
                pos += settings_mod.encodeFrameWithGrease(self.local_settings, greaseCode(indices[0]), buf[pos..]) catch
                    return error.BufferTooSmall;
                pos += frame.writeHeader(buf[pos..], greaseCode(indices[1]), 0) catch return error.BufferTooSmall;
            } else {
                pos += settings_mod.encodeFrame(self.local_settings, buf[pos..]) catch return error.BufferTooSmall;
            }
            return pos;
        }

        /// Process bytes received on the peer's control stream.
        ///
        /// Handles SETTINGS, GOAWAY, MAX_PUSH_ID, CANCEL_PUSH and request
        /// PRIORITY_UPDATE on the client control stream. Ignores unknown frames.
        /// Processes as many complete frames as possible; stops silently at an
        /// incomplete frame (streaming: caller retains unconsumed bytes).
        ///
        /// Every frame header is checked before its payload is awaited: frame
        /// types never allowed here, and known frames with an impossible
        /// length, are rejected from the header alone. Known frames therefore
        /// fit within their respective payload caps. Unknown frames are skipped
        /// as their bytes arrive and count as consumed.
        ///
        /// Returns the number of bytes consumed. Any error is a connection
        /// error; close with `controlErrorCode(err)`. It is sticky: later
        /// calls return the same error without reading `buf`.
        pub fn processControlBytes(self: *Self, buf: []const u8) ControlError!usize {
            if (self.control_error) |err| return err;
            return self.consumeControlFrames(buf) catch |err| {
                self.control_error = err;
                return err;
            };
        }

        fn consumeControlFrames(self: *Self, buf: []const u8) ControlError!usize {
            var pos: usize = 0;
            while (pos < buf.len) {
                // Discard the rest of an unknown frame's payload.
                if (self.control_skip_remaining > 0) {
                    pos += self.skipControlPayload(buf.len - pos);
                    continue;
                }
                const hdr = frame.parseHeader(buf[pos..]) catch break;
                try self.checkControlFrameHeader(hdr);
                const payload_start = pos + hdr.header_len;
                if (!isKnownControlFrame(hdr.frame_type)) {
                    // Unknown or GREASE type: ignored — RFC 9114 §7.2.8, §9.
                    pos = payload_start;
                    self.control_skip_remaining = hdr.payload_len;
                    continue;
                }
                const payload_end = payloadEnd(buf.len, payload_start, hdr.payload_len) orelse
                    break; // incomplete payload (bounded by checkControlFrameHeader)
                try self.handleControlFrame(hdr.frame_type, buf[payload_start..payload_end]);
                pos = payload_end;
            }
            return pos;
        }

        /// Skip up to `available` bytes of the unknown payload being
        /// discarded. Returns the number of bytes skipped.
        fn skipControlPayload(self: *Self, available: usize) usize {
            const n: usize = @intCast(@min(self.control_skip_remaining, available));
            self.control_skip_remaining -= n;
            return n;
        }

        /// Frame types handled by `handleControlFrame`. Everything else that
        /// passes `checkControlFrameHeader` is ignored.
        fn isKnownControlFrame(frame_type: u64) bool {
            return switch (frame_type) {
                frame.FrameType.settings,
                frame.FrameType.goaway,
                frame.FrameType.max_push_id,
                frame.FrameType.cancel_push,
                frame.FrameType.priority_update_request,
                => true,
                else => false,
            };
        }

        /// Reject a frame whose type may not appear at this point of the peer's
        /// control stream, or whose length is impossible or too large for its
        /// type. Needs only the frame header, not the payload.
        fn checkControlFrameHeader(self: *const Self, hdr: frame.FrameHeader) ControlError!void {
            // The first frame MUST be SETTINGS — RFC 9114 §6.2.1.
            if (!self.peer_settings_received and hdr.frame_type != frame.FrameType.settings)
                return error.MissingSettings;
            switch (hdr.frame_type) {
                frame.FrameType.settings => {
                    // SETTINGS is sent exactly once — §7.2.4.
                    if (self.peer_settings_received) return error.DuplicateSettings;
                    if (hdr.payload_len > max_settings_payload_len) return error.SettingsTooLarge;
                },
                // Exactly one varint: 1 to 8 bytes — §7.2.3, §7.2.6, §7.2.7.
                // Any other length violates the frame layout (§7.1).
                frame.FrameType.goaway,
                frame.FrameType.max_push_id,
                frame.FrameType.cancel_push,
                => {
                    if (hdr.payload_len == 0 or hdr.payload_len > max_single_varint_payload_len)
                        return error.InvalidFrame;
                },
                frame.FrameType.priority_update_request => {
                    if (hdr.payload_len == 0) return error.InvalidFrame;
                    if (hdr.payload_len > max_priority_update_payload_len) return error.PriorityUpdateTooLarge;
                },
                // DATA, HEADERS and PUSH_PROMISE belong on request and push
                // streams — §7.2.1, §7.2.2, §7.2.5.
                frame.FrameType.data,
                frame.FrameType.headers,
                frame.FrameType.push_promise,
                => return error.UnexpectedFrame,
                else => {
                    // Frame types reserved from HTTP/2 — §7.2.8.
                    if (frame.FrameType.isReservedHttp2(hdr.frame_type)) return error.UnexpectedFrame;
                },
            }
        }

        fn handleControlFrame(self: *Self, frame_type: u64, payload: []const u8) ControlError!void {
            // checkControlFrameHeader has already run for this frame.
            switch (frame_type) {
                frame.FrameType.settings => {
                    self.peer_settings = settings_mod.decodePayload(payload) catch |err| return switch (err) {
                        // Payload ends inside a pair — §7.1.
                        error.Incomplete => error.InvalidFrame,
                        // Duplicate or HTTP/2-reserved identifier — §7.2.4, §7.2.4.1.
                        error.DuplicateSetting, error.ReservedSetting => error.InvalidSettings,
                    };
                    self.peer_settings_received = true;
                },
                frame.FrameType.goaway => {
                    // From a client, GOAWAY carries a push ID — RFC 9114 §5.2.
                    const id = frame.parseGoaway(payload) catch return error.InvalidFrame;
                    // The ID MUST NOT increase across GOAWAY frames — §5.2.
                    if (self.peer_goaway_id) |prev| {
                        if (id > prev) return error.InvalidId;
                    }
                    self.peer_goaway_id = id;
                    // allocatePushId refuses push IDs at or above `id`.
                },
                frame.FrameType.max_push_id => {
                    const push_id = frame.parseMaxPushId(payload) catch return error.InvalidFrame;
                    // MAX_PUSH_ID cannot be reduced — RFC 9114 §7.2.7.
                    if (self.max_push_id) |prev| {
                        if (push_id < prev) return error.InvalidId;
                    }
                    self.max_push_id = push_id;
                },
                frame.FrameType.cancel_push => {
                    const push_id = frame.parseCancelPush(payload) catch return error.InvalidFrame;
                    // A server receiving CANCEL_PUSH for a push ID it has not
                    // promised is H3_ID_ERROR — RFC 9114 §7.2.3. Every ID
                    // below next_push_id counts as allocated for a PUSH_PROMISE.
                    if (push_id >= self.next_push_id) return error.InvalidId;
                    // Future work: cancel the identified push stream.
                },
                frame.FrameType.priority_update_request => try self.handleRequestPriorityUpdate(payload),
                // Push updates need tracking of which IDs were actually promised.
                // Other unhandled frames are skipped by processControlBytes.
                else => unreachable,
            }
        }

        /// Look up the latest retained control-stream hint for a request ID.
        /// Null means no hint is retained. This value is independent of the
        /// Priority header returned by Request.priority().
        pub fn requestPriorityUpdate(self: *const Self, stream_id: u64) ?Priority {
            for (self.request_priority_updates[0..self.request_priority_update_count]) |entry| {
                if (entry.stream_id == stream_id) return entry.priority;
            }
            return null;
        }

        fn handleRequestPriorityUpdate(self: *Self, payload: []const u8) ControlError!void {
            const id = varint.decode(payload) catch return error.InvalidFrame;
            // Client-initiated bidirectional stream IDs have both low bits clear.
            if (id.value % 4 != 0) return error.InvalidId;
            if (self.max_client_request_streams) |limit| {
                if (id.value / 4 >= limit) return error.InvalidId;
            }

            // An invalid Structured Field is ignored as a whole. Keep any
            // earlier valid update for the same stream.
            const priority = Priority.parse(payload[id.consumed..]) catch return;
            const entries = &self.request_priority_updates;
            const count = self.request_priority_update_count;
            var index: usize = 0;
            while (index < count and entries[index].stream_id != id.value) : (index += 1) {}

            if (index < count) {
                std.mem.copyForwards(RequestPriorityUpdate, entries[index .. count - 1], entries[index + 1 .. count]);
            } else if (count == entries.len) {
                std.mem.copyForwards(RequestPriorityUpdate, entries[0 .. count - 1], entries[1..count]);
            } else {
                self.request_priority_update_count += 1;
            }
            entries[self.request_priority_update_count - 1] = .{ .stream_id = id.value, .priority = priority };
        }

        // ---- Unidirectional streams -----------------------------------------

        /// Process bytes received on a unidirectional stream the peer opened:
        /// read the stream type (RFC 9114 §6.2) and, on the control stream,
        /// the frames after it.
        ///
        /// Returns how many bytes of `buf` are used up. Drop those, and pass
        /// the rest again with the bytes that follow them. A partial stream
        /// type (at most 7 bytes) uses up nothing.
        /// The receive buffer needs room for 16 KiB + 16 bytes for the largest
        /// control payload and its frame header. A complete stream type is
        /// consumed even when the first frame is incomplete.
        ///
        /// What happens next depends on `stream.kind`:
        ///   control        frames are handled as by `processControlBytes`.
        ///   qpack_encoder, qpack_decoder
        ///                  only the type is used up. The bytes after it are
        ///                  unvalidated QPACK instructions. Discard them as
        ///                  they arrive. This connection uses static-only QPACK.
        ///   ignored        everything is used up.
        ///
        /// Data that arrives with FIN is passed here first, then the closure
        /// to `uniStreamClosed`.
        ///
        /// Any error is a connection error; close with `uniStreamAction(err)`.
        /// It is sticky: later calls to this and `uniStreamClosed` return it.
        pub fn processUniStream(self: *Self, stream: *UniStream, buf: []const u8) UniStreamError!usize {
            try self.checkUniStreamState();
            var pos: usize = 0;
            if (stream.kind == .pending) {
                const stream_type = varint.decode(buf) catch return 0;
                pos = stream_type.consumed;
                stream.kind = self.openUniStream(stream_type.value) catch |err|
                    return self.failUniStream(err);
            }
            return switch (stream.kind) {
                .pending => unreachable,
                .control => pos + (self.processControlBytes(buf[pos..]) catch |err|
                    return self.failUniStream(err)),
                .qpack_encoder, .qpack_decoder => pos,
                .ignored => buf.len,
            };
        }

        /// Report that the peer closed (FIN) or reset a unidirectional stream
        /// it opened. Closing the control or a QPACK stream is
        /// error.ClosedCriticalStream (RFC 9114 §6.2.1, RFC 9204 §4.2); any
        /// other stream may close, including before its type has arrived.
        /// Pass data arriving with FIN to `processUniStream` before this call.
        ///
        /// This covers the peer's streams. A STOP_SENDING for our own control
        /// or QPACK stream closes a critical stream too: close the connection
        /// with H3_CLOSED_CRITICAL_STREAM.
        pub fn uniStreamClosed(self: *Self, stream: *const UniStream) UniStreamError!void {
            try self.checkUniStreamState();
            switch (stream.kind) {
                .control, .qpack_encoder, .qpack_decoder => return self.failUniStream(error.ClosedCriticalStream),
                .pending, .ignored => {},
            }
        }

        fn checkUniStreamState(self: *const Self) UniStreamError!void {
            if (self.uni_stream_error) |err| return err;
            if (self.control_error) |err| return err;
        }

        fn failUniStream(self: *Self, err: UniStreamError) UniStreamError {
            self.uni_stream_error = err;
            return err;
        }

        fn openUniStream(self: *Self, stream_type: u64) UniStreamError!UniStream.Kind {
            const kind: UniStream.Kind, const opened: *bool = switch (stream_type) {
                stream_mod.StreamType.control => .{ .control, &self.peer_control_stream },
                stream_mod.StreamType.qpack_encoder => .{ .qpack_encoder, &self.peer_qpack_encoder_stream },
                stream_mod.StreamType.qpack_decoder => .{ .qpack_decoder, &self.peer_qpack_decoder_stream },
                // Only a server pushes — RFC 9114 §6.2.2.
                stream_mod.StreamType.push => return error.StreamCreation,
                // Unknown and reserved types are not errors — §6.2, §6.2.3.
                else => return .ignored,
            };
            // At most one of each — RFC 9114 §6.2.1, RFC 9204 §4.2.
            if (opened.*) return error.StreamCreation;
            opened.* = true;
            return kind;
        }

        // ---- Request stream processing --------------------------------------

        /// Dispatch a buffered request once the peer's sending direction has
        /// ended with FIN. The DATA length is final only then.
        ///
        /// Request limits are checked when this function runs. Until FIN,
        /// stop buffering and reset the stream once its byte count exceeds
        /// `16 + max_request_header_block + max_request_body_size + max_request_skipped_size`
        /// (about 96 KiB by default). No accepted request is longer. The 16
        /// bytes cover the maximum type and length prefix of initial HEADERS.
        ///
        /// in_buf: raw bytes of the request stream — RFC 9114 §4.1: a HEADERS
        ///         frame, zero or more DATA frames, and an optional trailing
        ///         HEADERS frame (trailer section). Frames of unknown type
        ///         may appear anywhere and are skipped (§9). The handler gets
        ///         the payloads of every DATA frame joined in order. Trailer
        ///         fields are decoded and discarded. The handler gets several
        ///         cookie field lines as one, joined with "; " (§4.2.1).
        ///
        /// Errors, all returned before the handler runs:
        ///   Incomplete     missing HEADERS (stream error H3_REQUEST_INCOMPLETE)
        ///                  or a frame cut off at FIN (connection error
        ///                  H3_FRAME_ERROR). `requestAction` tells them apart.
        ///   UnexpectedFrame  a frame not allowed on a request stream
        ///                  (CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY,
        ///                  MAX_PUSH_ID, or an HTTP/2 type 0x02/0x06/0x08/0x09),
        ///                  DATA before HEADERS, or DATA or HEADERS after the
        ///                  trailers. A connection error of type
        ///                  H3_FRAME_UNEXPECTED — §4.1, §7.2.
        ///   HeaderBlockTooLarge  the first HEADERS frame is longer than
        ///                  Config.max_request_header_block.
        ///   BodyTooLarge   the DATA payloads add up to more than
        ///                  Config.max_request_body_size.
        ///   SkippedFramesTooLarge  the unknown frames, trailers and frame
        ///                  headers add up to more than
        ///                  Config.max_request_skipped_size.
        ///   InvalidHeaders  QPACK could not decompress a field section.
        ///                   Connection error QPACK_DECOMPRESSION_FAILED.
        ///   InvalidFrame  malformed request headers, trailers or Content-Length.
        ///                 Stream error H3_MESSAGE_ERROR.
        ///   TooManyHeaders / HeaderSectionTooLarge  decoded field limits.
        /// Field and body limits apply to the request stream. Use 431 or 413
        /// or reset with H3_EXCESSIVE_LOAD. For SkippedFramesTooLarge,
        /// close the connection with H3_EXCESSIVE_LOAD.
        ///
        /// BufferTooSmall, PeerFieldSectionTooLarge and InvalidResponse are
        /// returned after the handler runs. Do not process the request again.
        ///
        /// InvalidResponse: the status is outside 200–599, a field name is not
        /// a lowercase token, a value has leading or trailing space or tab or
        /// a control other than an interior tab, or a connection-specific
        /// field (including `te`) is present. Also: content-length is repeated,
        /// is not a decimal number or differs from the body length; a reply to
        /// HEAD or a 204, 205 or 304 response has a body; a 204 or a 2xx reply
        /// to CONNECT has content-length. A 304, and a reply to HEAD other than
        /// 205, may give any content-length. Nothing is rewritten or dropped.
        /// BufferTooSmall: `headers.len` or `push_count` is over its maximum.
        /// A push that buildPushPromise rejects is left out, and the response
        /// is still written.
        ///
        /// out_buf: destination for response stream bytes.  Written in order:
        ///         PUSH_PROMISE frames (one per queued push, if any)
        ///         HEADERS frame (response headers)
        ///         DATA frame    (response body, omitted if empty)
        ///
        /// Read pushed IDs from the PUSH_PROMISE frames written: a push that
        /// cannot be built hands its ID to the next one.
        ///
        /// handler: the protocol-agnostic handler to dispatch to.
        ///
        /// Returns the number of bytes written to out_buf.
        pub fn processRequest(
            self: *Self,
            in_buf: []const u8,
            out_buf: []u8,
            handler: Handler,
        ) Error!usize {
            // -- 1. Walk the frames: HEADERS block, body, trailers -----------
            const msg = try self.parseRequestFrames(in_buf);

            // -- 2. Decode trailers first so the initial fields can reuse
            //       the same scratch and stay live through the handler.
            if (msg.trailers) |block| {
                self.validateRequestTrailers(block) catch |err| {
                    // Errors decoding the initial headers or checking their
                    // field limits take precedence over the trailer error.
                    _ = try self.decodeRequestHeaders(msg.headers);
                    return err;
                };
            }
            const fields = try self.decodeRequestHeaders(msg.headers);

            // -- 3–4. Validate fields and attach the request body -----------
            const req = try buildRequest(fields, msg.body, &self.req_cookie);

            // -- 5. Dispatch to handler ---------------------------------------
            var res: Response = .{};
            handler(&req, &res);
            // Checked before any push ID is taken or byte written.
            try validateResponse(&res, req.method);

            // -- 6. Write response to out_buf ---------------------------------
            var out_pos: usize = 0;

            // 6a. PUSH_PROMISE frames (one per queued push).
            // An error from here on returns no bytes, so nothing built below
            // gets sent.
            const next_push_id = self.next_push_id;
            errdefer self.next_push_id = next_push_id;
            for (res.pushes()) |*p| {
                if (self.allocatePushId()) |push_id| {
                    const n = self.buildPushPromise(push_id, p, out_buf[out_pos..]) catch {
                        // Not promised: leave the ID for the next push.
                        self.next_push_id = push_id;
                        continue;
                    };
                    out_pos += n;
                } else |_| {
                    // PushNotAllowed — skip silently.
                }
            }

            // 6b. HEADERS frame (response headers).
            // Stack-allocate encoding scratch — avoids heap, avoids struct growth.
            var enc_fields: [max_response_fields]QpackField = undefined;
            var enc_count: usize = 0;
            var enc_buf: [4096]u8 = undefined;

            // :status pseudo-header (3-char ASCII decimal).
            var status_buf: [3]u8 = undefined;
            const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{res.status}) catch
                return error.BufferTooSmall;
            enc_fields[enc_count] = .{ .name = ":status", .value = status_str };
            enc_count += 1;

            for (res.headers.items()) |h| {
                if (enc_count >= enc_fields.len) return error.BufferTooSmall;
                enc_fields[enc_count] = .{ .name = h.name, .value = h.value };
                enc_count += 1;
            }
            if (fieldSectionSize(enc_fields[0..enc_count]) > self.peer_settings.max_field_section_size)
                return error.PeerFieldSectionTooLarge;

            const qpack_len = qpack_enc.encode(enc_fields[0..enc_count], &enc_buf, null) catch
                return error.BufferTooSmall;

            const h_hdr_len = frame.writeHeader(out_buf[out_pos..], frame.FrameType.headers, qpack_len) catch
                return error.BufferTooSmall;
            out_pos += h_hdr_len;
            if (out_pos + qpack_len > out_buf.len) return error.BufferTooSmall;
            @memcpy(out_buf[out_pos .. out_pos + qpack_len], enc_buf[0..qpack_len]);
            out_pos += qpack_len;

            // 6c. DATA frame (response body) — omitted if empty.
            if (res.body.len > 0) {
                const d_hdr_len = frame.writeHeader(out_buf[out_pos..], frame.FrameType.data, res.body.len) catch
                    return error.BufferTooSmall;
                out_pos += d_hdr_len;
                if (out_pos + res.body.len > out_buf.len) return error.BufferTooSmall;
                @memcpy(out_buf[out_pos .. out_pos + res.body.len], res.body);
                out_pos += res.body.len;
            }

            return out_pos;
        }

        fn decodeRequestFields(self: *Self, block: []const u8) Error![]const QpackField {
            const count = qpack_dec.decode(block, &self.req_fields, &self.req_strings, null) catch |err| return switch (err) {
                error.TooManyFields, error.BufferTooSmall => error.TooManyHeaders,
                else => error.InvalidHeaders,
            };
            const fields = self.req_fields[0..count];
            if (fieldSectionSize(fields) > self.local_settings.max_field_section_size)
                return error.HeaderSectionTooLarge;
            return fields;
        }

        fn decodeRequestHeaders(self: *Self, block: []const u8) Error![]const QpackField {
            const fields = try self.decodeRequestFields(block);
            if (fields.len > server_types.MAX_HEADERS) {
                var regular_count: usize = 0;
                for (fields) |field| {
                    if (!std.mem.startsWith(u8, field.name, ":")) regular_count += 1;
                }
                if (regular_count > server_types.MAX_HEADERS) return error.TooManyHeaders;
            }
            return fields;
        }

        fn validateRequestTrailers(self: *Self, block: []const u8) Error!void {
            for (try self.decodeRequestFields(block)) |f| {
                try validateFieldValue(f.value);
                try validateRegularField(f, .trailers);
                if (std.mem.eql(u8, f.name, "content-length")) return error.InvalidFrame;
            }
        }

        /// Where the parts of a request stream are, as found by
        /// `parseRequestFrames`.
        const RequestFrames = struct {
            /// The QPACK blocks of the first and optional trailing HEADERS.
            headers: []const u8,
            trailers: ?[]const u8,
            /// Every DATA payload joined in order: a slice of in_buf when at
            /// most one DATA frame is non-empty, otherwise of `req_body`.
            body: []const u8,
        };

        /// Walk every frame of a request stream — RFC 9114 §4.1, §7.2, §9.
        /// See `processRequest` for the rules and errors.
        fn parseRequestFrames(self: *Self, in_buf: []const u8) Error!RequestFrames {
            var headers: ?[]const u8 = null;
            var trailers: ?[]const u8 = null;
            var body: []const u8 = "";
            // True once `body` points into req_body rather than in_buf.
            var body_joined = false;
            // Bytes read and dropped: the payloads of unknown frames and
            // trailers, and the type and length fields of every frame except
            // the request's HEADERS frame. Counting frame headers stops a peer
            // from sending empty frames without limit.
            var skipped: usize = 0;

            var pos: usize = 0;
            while (pos < in_buf.len) {
                const hdr = frame.parseHeader(in_buf[pos..]) catch return error.Incomplete;

                // Checks that need only the frame header.
                const is_request_headers = hdr.frame_type == frame.FrameType.headers and
                    headers == null;
                switch (hdr.frame_type) {
                    frame.FrameType.headers => {
                        if (trailers != null) return error.UnexpectedFrame;
                        // Compared as u64 so a wire length is never cast down.
                        if (is_request_headers and hdr.payload_len > cfg.max_request_header_block)
                            return error.HeaderBlockTooLarge;
                    },
                    frame.FrameType.data => {
                        if (headers == null or trailers != null) return error.UnexpectedFrame;
                        // body.len <= max_request_body_size, so no underflow;
                        // compared as u64 so a wire length is never cast down.
                        if (hdr.payload_len > cfg.max_request_body_size - body.len)
                            return error.BodyTooLarge;
                    },
                    else => {
                        if (isForbiddenOnRequestStream(hdr.frame_type)) return error.UnexpectedFrame;
                        // Any other type is unknown or reserved: skipped (§9).
                    },
                }
                // header_len <= 16 and payload_len < 2^62: no u64 overflow.
                const dropped: u64 = if (is_request_headers)
                    0
                else if (hdr.frame_type == frame.FrameType.data)
                    hdr.header_len
                else
                    hdr.header_len + hdr.payload_len;
                // skipped <= max_request_skipped_size; compared as u64 (#2).
                if (dropped > cfg.max_request_skipped_size - skipped)
                    return error.SkippedFramesTooLarge;
                skipped += @intCast(dropped);

                const payload_start = pos + hdr.header_len;
                const payload_end = payloadEnd(in_buf.len, payload_start, hdr.payload_len) orelse
                    return error.Incomplete;
                const payload = in_buf[payload_start..payload_end];

                switch (hdr.frame_type) {
                    frame.FrameType.headers => {
                        if (is_request_headers) {
                            headers = payload;
                        } else {
                            trailers = payload;
                        }
                    },
                    frame.FrameType.data => if (payload.len > 0) {
                        if (body.len == 0) {
                            body = payload; // zero-copy while there is one chunk
                        } else {
                            if (!body_joined) {
                                @memcpy(self.req_body[0..body.len], body);
                                body_joined = true;
                            }
                            const new_len = body.len + payload.len;
                            @memcpy(self.req_body[body.len..new_len], payload);
                            body = self.req_body[0..new_len];
                        }
                    },
                    else => {},
                }
                pos = payload_end;
            }

            return .{ .headers = headers orelse return error.Incomplete, .trailers = trailers, .body = body };
        }

        // ---- Server push ----------------------------------------------------

        /// Allocate the next push ID.
        ///
        /// Returns error.PushNotAllowed if:
        ///   - the client has not sent MAX_PUSH_ID, or
        ///   - next_push_id > max_push_id (limit exhausted).
        pub fn allocatePushId(self: *Self) Error!u64 {
            const max = self.max_push_id orelse return error.PushNotAllowed;
            if (self.next_push_id > max) return error.PushNotAllowed;
            // No pushes at or above the client's GOAWAY push ID — §5.2.
            if (self.peer_goaway_id) |g| {
                if (self.next_push_id >= g) return error.PushNotAllowed;
            }
            const id = self.next_push_id;
            self.next_push_id += 1;
            return id;
        }

        /// Write a PUSH_PROMISE frame for a push promise into buf.
        ///
        /// Encodes the push's :method, :path, and extra headers via QPACK
        /// (static-only).  Returns bytes written.
        ///
        /// `headers` must start with `:scheme` and `:authority`.
        ///
        /// Returns error.InvalidPushPromise, writing nothing, if the method is
        /// not GET or HEAD, the path does not start with "/", `:scheme` or
        /// `:authority` is missing or invalid, content-length is not a single
        /// 0, or a header would make the request malformed (RFC 9114 §4.3.1,
        /// §4.6). `:authority` cannot be empty, and for http and https it
        /// must be a host and optional port, with no userinfo. A Host field
        /// must equal it.
        pub fn buildPushPromise(
            self: *const Self,
            push_id: u64,
            p: *const PushPromise,
            buf: []u8,
        ) Error!usize {
            var enc_fields: [max_push_promise_fields]QpackField = undefined;
            var enc_count: usize = 0;
            var enc_buf: [4096]u8 = undefined;

            try validatePushPromise(p);

            enc_fields[enc_count] = .{ .name = ":method", .value = p.method };
            enc_count += 1;
            enc_fields[enc_count] = .{ .name = ":path", .value = p.path };
            enc_count += 1;
            for (p.headers.items()) |h| {
                if (enc_count >= enc_fields.len) return error.BufferTooSmall;
                enc_fields[enc_count] = .{ .name = h.name, .value = h.value };
                enc_count += 1;
            }
            if (fieldSectionSize(enc_fields[0..enc_count]) > self.peer_settings.max_field_section_size)
                return error.PeerFieldSectionTooLarge;

            const qpack_len = qpack_enc.encode(enc_fields[0..enc_count], &enc_buf, null) catch
                return error.BufferTooSmall;
            return push_mod.writePushPromise(buf, push_id, enc_buf[0..qpack_len]) catch
                return error.BufferTooSmall;
        }

        /// Write a push stream opening (stream_type=0x01 + push_id) into buf.
        ///
        /// The caller opens a new unidirectional QUIC stream, sends these bytes
        /// first, then sends HEADERS + DATA frames for the pushed response. For
        /// a HEAD promise, send no DATA (RFC 9110 §9.3.2).
        pub fn buildPushStreamOpening(_: *const Self, push_id: u64, buf: []u8) Error!usize {
            return push_mod.writePushStreamOpening(buf, push_id) catch return error.BufferTooSmall;
        }

        // ---- Shutdown -------------------------------------------------------

        /// Begin or refine graceful shutdown. Writes a GOAWAY frame into buf
        /// (the caller sends it on the control stream) and enters draining.
        ///
        /// `goaway_id` is the first client-initiated bidirectional stream ID
        /// that will not be processed (RFC 9114 §5.2): a multiple of 4, at
        /// most `shutdown.max_goaway_id`, never larger than a previous one.
        /// Send `max_goaway_id` first, then the real ID, then call
        /// finishShutdown().
        ///
        /// An invalid ID (error.InvalidId) or an increasing one
        /// (error.GoawayIdIncreased) is returned as error.ShutdownError.
        pub fn initiateShutdown(self: *Self, goaway_id: u64, buf: []u8) Error!usize {
            return self.shutdown.initiateShutdown(goaway_id, buf) catch |err| switch (err) {
                error.BufferTooSmall => error.BufferTooSmall,
                else => error.ShutdownError,
            };
        }

        /// No further GOAWAY will be sent; close once no requests remain.
        pub fn finishShutdown(self: *Self) Error!void {
            return self.shutdown.finishShutdown() catch return error.ShutdownError;
        }

        /// Record that a request on `stream_id` has started. Returns
        /// error.RequestRejected when the stream is at or above the GOAWAY
        /// ID; the caller resets it with H3_REQUEST_REJECTED. Valid while
        /// draining. A stream ID that is not client-initiated bidirectional
        /// (not a multiple of 4) returns error.ShutdownError.
        pub fn requestStarted(self: *Self, stream_id: u64) Error!void {
            return self.shutdown.requestStarted(stream_id) catch |err| switch (err) {
                error.RequestRejected => error.RequestRejected,
                else => error.ShutdownError,
            };
        }

        /// Record that a request has finished.
        /// Transitions to closed if draining and no more in-flight requests.
        pub fn requestFinished(self: *Self) void {
            self.shutdown.requestFinished();
        }

        pub fn isDraining(self: *const Self) bool {
            return self.shutdown.isDraining();
        }

        /// True once finishShutdown() has been called and no requests are in
        /// flight. Without finishShutdown() the connection never closes.
        pub fn isClosed(self: *const Self) bool {
            return self.shutdown.isClosed();
        }
    };
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

const DefaultConn = Connection(.{});

test "Connection: default state" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};
    try std_.testing.expect(!conn.peer_settings_received);
    try std_.testing.expect(!conn.isDraining());
    try std_.testing.expect(!conn.isClosed());
    try std_.testing.expectEqual(@as(?u64, null), conn.max_push_id);
    try std_.testing.expectEqual(@as(u64, 0), conn.next_push_id);
}

test "Connection.buildControlStreamOpening: one GREASE setting and frame by default" {
    var conn: DefaultConn = .{};
    conn.init(.{ .qpack_max_table_capacity = 4096 });

    var buf: [64]u8 = undefined;
    const n = try conn.buildControlStreamOpening(&buf);

    try std.testing.expectEqual(@as(u8, 0x00), buf[0]);

    const hdr = try frame.parseHeader(buf[1..n]);
    try std.testing.expectEqual(frame.FrameType.settings, hdr.frame_type);

    const payload_start = 1 + hdr.header_len;
    const payload_end = payload_start + @as(usize, @intCast(hdr.payload_len));
    const payload = buf[payload_start..payload_end];
    const known_id = try varint.decode(payload);
    try std.testing.expectEqual(settings_mod.SettingId.qpack_max_table_capacity, known_id.value);
    const known_value = try varint.decode(payload[known_id.consumed..]);
    try std.testing.expectEqual(@as(u64, 4096), known_value.value);
    const reserved = payload[known_id.consumed + known_value.consumed ..];
    const reserved_id = try varint.decode(reserved);
    try std.testing.expect(reserved_id.value >= 0x21 and (reserved_id.value - 0x21) % 0x1f == 0);
    const reserved_value = try varint.decode(reserved[reserved_id.consumed..]);
    try std.testing.expectEqual(reserved.len, reserved_id.consumed + reserved_value.consumed);

    const reserved_frame = try frame.parseHeader(buf[payload_end..n]);
    try std.testing.expect(reserved_frame.frame_type >= 0x21 and (reserved_frame.frame_type - 0x21) % 0x1f == 0);
    try std.testing.expectEqual(@as(u64, 0), reserved_frame.payload_len);
    try std.testing.expectEqual(n, payload_end + reserved_frame.header_len);
}

test "Connection.buildControlStreamOpening: GREASE can be disabled" {
    const conn: Connection(.{ .grease = false }) = .{};
    var buf: [3]u8 = undefined;
    const n = try conn.buildControlStreamOpening(&buf);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x04, 0x00 }, buf[0..n]);
}

test "Connection.processControlBytes: processes SETTINGS frame" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    // Build a SETTINGS frame with qpack_max_table_capacity = 8192.
    var buf: [64]u8 = undefined;
    const n = try settings_mod.encodeFrame(.{ .qpack_max_table_capacity = 8192 }, &buf);

    const consumed = try conn.processControlBytes(buf[0..n]);
    try std_.testing.expectEqual(n, consumed);
    try std_.testing.expect(conn.peer_settings_received);
    try std_.testing.expectEqual(@as(u64, 8192), conn.peer_settings.qpack_max_table_capacity);
}

test "Connection.processControlBytes: SETTINGS + MAX_PUSH_ID" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var buf: [64]u8 = undefined;
    var pos: usize = 0;
    pos += try settings_mod.encodeFrame(.{}, &buf);
    pos += try frame.writeMaxPushId(buf[pos..], 99);

    _ = try conn.processControlBytes(buf[0..pos]);
    try std_.testing.expectEqual(@as(?u64, 99), conn.max_push_id);
}

test "Connection.processControlBytes: partial buffer stops cleanly" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var full_buf: [64]u8 = undefined;
    const n = try settings_mod.encodeFrame(.{}, &full_buf);

    // Feed only half the frame — should consume 0 bytes, no error.
    const consumed = try conn.processControlBytes(full_buf[0 .. n / 2]);
    try std_.testing.expectEqual(@as(usize, 0), consumed);
    try std_.testing.expect(!conn.peer_settings_received);
}

test "Connection.processControlBytes: non-SETTINGS first frame is an error" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var buf: [16]u8 = undefined;
    const n = try frame.writeGoaway(&buf, 0);
    try std_.testing.expectError(error.MissingSettings, conn.processControlBytes(buf[0..n]));
}

test "Connection.processControlBytes: duplicate SETTINGS returns error" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};
    var buf: [64]u8 = undefined;
    var pos: usize = 0;
    pos += try settings_mod.encodeFrame(.{}, buf[0..]);
    pos += try settings_mod.encodeFrame(.{}, buf[pos..]);
    try std_.testing.expectError(error.DuplicateSettings, conn.processControlBytes(buf[0..pos]));
}

// -- control-stream validation: misbehaving peers (RFC 9114 §6.2.1, §7) -------

/// Builds the bytes a peer writes on its control stream (after the stream type).
const ControlWire = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    fn settings(self: *ControlWire, s: Settings) !void {
        self.len += try settings_mod.encodeFrame(s, self.buf[self.len..]);
    }

    /// A frame with an arbitrary type and payload.
    fn raw(self: *ControlWire, frame_type: u64, payload: []const u8) !void {
        self.len += try frame.writeHeader(self.buf[self.len..], frame_type, payload.len);
        @memcpy(self.buf[self.len .. self.len + payload.len], payload);
        self.len += payload.len;
    }

    fn bytes(self: *const ControlWire) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Feed `wire` to a fresh connection and expect `expected`, which must map to
/// connection error `code`.
fn expectControlError(wire: *const ControlWire, expected: ControlError, code: H3Error) !void {
    var conn: DefaultConn = .{};
    try std.testing.expectError(expected, conn.processControlBytes(wire.bytes()));
    try std.testing.expectEqual(code, controlErrorCode(expected));
}

test "PRIORITY_UPDATE: buffers a request hint received before the request stream" {
    var conn: DefaultConn = .{ .max_client_request_streams = 17 };
    var w: ControlWire = .{};
    try w.settings(.{});
    const settings_len = w.len;
    try w.raw(frame.FrameType.priority_update_request, "\x40\x40u=1, i");
    try std.testing.expectEqual(settings_len, try conn.processControlBytes(w.bytes()[0 .. w.len - 1]));
    try std.testing.expectEqual(null, conn.requestPriorityUpdate(64));

    const update = w.bytes()[settings_len..];
    try std.testing.expectEqual(update.len, try conn.processControlBytes(update));
    try std.testing.expectEqual(@as(?Priority, .{ .urgency = 1, .incremental = true }), conn.requestPriorityUpdate(64));

    w = .{};
    try w.raw(frame.FrameType.priority_update_request, "\x40\x40u=2, i=?");
    try w.raw(frame.FrameType.priority_update_request, "\x00i");
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?Priority, .{ .urgency = 1, .incremental = true }), conn.requestPriorityUpdate(64));
    try std.testing.expectEqual(@as(?Priority, .{ .incremental = true }), conn.requestPriorityUpdate(0));

    w = .{};
    try w.raw(frame.FrameType.priority_update_request, "\x40\x40");
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?Priority, .{}), conn.requestPriorityUpdate(64));
}

test "PRIORITY_UPDATE: replacing a hint refreshes its place in the bounded cache" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    for (0..max_request_priority_updates) |i| {
        var payload: [1]u8 = undefined;
        _ = try varint.encode(&payload, i * 4);
        try w.raw(frame.FrameType.priority_update_request, &payload);
    }
    try w.raw(frame.FrameType.priority_update_request, "\x00u=2");
    try w.raw(frame.FrameType.priority_update_request, "\x40\x40u=5");
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?Priority, .{ .urgency = 2 }), conn.requestPriorityUpdate(0));
    try std.testing.expectEqual(null, conn.requestPriorityUpdate(4));
    try std.testing.expectEqual(@as(?Priority, .{ .urgency = 5 }), conn.requestPriorityUpdate(64));
}

test "PRIORITY_UPDATE: validates SETTINGS order, payload framing and request IDs" {
    var w: ControlWire = .{};
    try w.raw(frame.FrameType.priority_update_request, "\x00u=1");
    try expectControlError(&w, error.MissingSettings, .missing_settings);

    for ([_][]const u8{ "", "\x40" }) |payload| {
        w = .{};
        try w.settings(.{});
        try w.raw(frame.FrameType.priority_update_request, payload);
        try expectControlError(&w, error.InvalidFrame, .frame_error);
    }

    for ([_][]const u8{ "\x01u=1", "\x02u=1", "\x03u=1" }) |payload| {
        w = .{};
        try w.settings(.{});
        try w.raw(frame.FrameType.priority_update_request, payload);
        try expectControlError(&w, error.InvalidId, .id_error);
    }

    var conn: DefaultConn = .{ .max_client_request_streams = 1 };
    w = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.priority_update_request, "\x04u=1");
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(w.bytes()));
}

test "control stream: first frame not SETTINGS is H3_MISSING_SETTINGS" {
    // A frame type that is forbidden anyway still reports the missing SETTINGS.
    for ([_]u64{ frame.FrameType.goaway, frame.FrameType.data, 0x21 }) |t| {
        var w: ControlWire = .{};
        try w.raw(t, &.{0});
        try expectControlError(&w, error.MissingSettings, .missing_settings);
    }
}

test "control stream: second SETTINGS is H3_FRAME_UNEXPECTED" {
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.settings(.{ .qpack_max_table_capacity = 4096 });
    try expectControlError(&w, error.DuplicateSettings, .frame_unexpected);
}

test "control stream: DATA, HEADERS, PUSH_PROMISE are H3_FRAME_UNEXPECTED (§7.2.1, §7.2.2, §7.2.5)" {
    const types = [_]u64{ frame.FrameType.data, frame.FrameType.headers, frame.FrameType.push_promise };
    for (types) |t| {
        var w: ControlWire = .{};
        try w.settings(.{});
        try w.raw(t, &.{ 0x00, 0x00 });
        try expectControlError(&w, error.UnexpectedFrame, .frame_unexpected);
    }
}

test "control stream: HTTP/2 frame types 0x02, 0x06, 0x08, 0x09 are H3_FRAME_UNEXPECTED (§7.2.8)" {
    for ([_]u64{ 0x02, 0x06, 0x08, 0x09 }) |t| {
        var w: ControlWire = .{};
        try w.settings(.{});
        try w.raw(t, &.{0x00});
        try expectControlError(&w, error.UnexpectedFrame, .frame_unexpected);
    }
}

test "control stream: forbidden frame is rejected from its header alone" {
    // DATA claiming a 1 MiB payload, none of which has arrived. Waiting for
    // the payload would make the caller buffer it.
    var w: ControlWire = .{};
    try w.settings(.{});
    w.len += try frame.writeHeader(w.buf[w.len..], frame.FrameType.data, 1 << 20);
    try expectControlError(&w, error.UnexpectedFrame, .frame_unexpected);
}

test "control stream: unknown and GREASE frame types are still ignored" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(0x21, &.{ 1, 2, 3 }); // GREASE: 0x1f * 0 + 0x21
    try w.raw(0x2f, &.{}); // unassigned
    try w.raw(frame.FrameType.max_push_id, &.{7});
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?u64, 7), conn.max_push_id);
}

const one_gib: u64 = 1 << 30;

test "control stream: GOAWAY, MAX_PUSH_ID, CANCEL_PUSH announcing a huge payload are H3_FRAME_ERROR" {
    const types = [_]u64{ frame.FrameType.goaway, frame.FrameType.max_push_id, frame.FrameType.cancel_push };
    for (types) |t| {
        // Header only: 1 GiB announced, none of it sent.
        var w: ControlWire = .{};
        try w.settings(.{});
        w.len += try frame.writeHeader(w.buf[w.len..], t, one_gib);
        try expectControlError(&w, error.InvalidFrame, .frame_error);

        // 9 bytes: longer than any varint.
        var w9: ControlWire = .{};
        try w9.settings(.{});
        try w9.raw(t, &.{ 0xc0, 0, 0, 0, 0, 0, 0, 1, 0 });
        try expectControlError(&w9, error.InvalidFrame, .frame_error);
    }
}

test "control stream: GOAWAY with an 8-byte varint payload is accepted" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.goaway, &.{ 0xc0, 0, 0, 0, 0, 0, 0, 4 });
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?u64, 4), conn.peer_goaway_id);
}

test "control stream: SETTINGS announcing a huge payload is H3_EXCESSIVE_LOAD" {
    var w: ControlWire = .{};
    w.len += try frame.writeHeader(&w.buf, frame.FrameType.settings, one_gib);
    try expectControlError(&w, error.SettingsTooLarge, .excessive_load);

    // One byte over the cap.
    var w1: ControlWire = .{};
    w1.len += try frame.writeHeader(&w1.buf, frame.FrameType.settings, max_settings_payload_len + 1);
    try expectControlError(&w1, error.SettingsTooLarge, .excessive_load);
}

test "control stream: SETTINGS at the size cap waits for its payload" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    w.len += try frame.writeHeader(&w.buf, frame.FrameType.settings, max_settings_payload_len);
    try std.testing.expectEqual(@as(usize, 0), try conn.processControlBytes(w.bytes()));
    try std.testing.expect(!conn.peer_settings_received);
}

test "control stream: unknown frame announcing a huge payload is skipped as it arrives" {
    for ([_]u64{ 0x21, 0x40 }) |t| { // GREASE and unassigned
        var conn: DefaultConn = .{};
        var w: ControlWire = .{};
        try w.settings(.{});
        w.len += try frame.writeHeader(w.buf[w.len..], t, one_gib);
        @memset(w.buf[w.len .. w.len + 100], 0xaa);
        w.len += 100;
        // Header and the 100 payload bytes present are all consumed.
        try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
        try std.testing.expectEqual(one_gib - 100, conn.control_skip_remaining);

        // Later chunks are consumed too, even ones that look like frames.
        var chunk: [30]u8 = undefined;
        for (0..10) |k| @memcpy(chunk[k * 3 ..][0..3], &[_]u8{ frame.FrameType.data, 0x01, 0x00 });
        try std.testing.expectEqual(chunk.len, try conn.processControlBytes(&chunk));
        try std.testing.expectEqual(one_gib - 100 - chunk.len, conn.control_skip_remaining);
    }
}

test "control stream: frames after a skipped unknown frame are processed" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    var payload: [200]u8 = undefined;
    @memset(&payload, 0x55);
    try w.raw(0x21, &payload);
    try w.raw(frame.FrameType.max_push_id, &.{7});
    const all = w.bytes();

    // Feed in 7-byte pieces, as a transport might; keep unconsumed bytes.
    var fed: usize = 0;
    var consumed: usize = 0;
    while (fed < all.len) {
        fed = @min(fed + 7, all.len);
        consumed += try conn.processControlBytes(all[consumed..fed]);
    }
    try std.testing.expectEqual(all.len, consumed);
    try std.testing.expectEqual(@as(u64, 0), conn.control_skip_remaining);
    try std.testing.expectEqual(@as(?u64, 7), conn.max_push_id);
}

test "control stream: decreasing MAX_PUSH_ID is H3_ID_ERROR (§7.2.7)" {
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.max_push_id, &.{10});
    try w.raw(frame.FrameType.max_push_id, &.{10}); // equal: allowed
    try w.raw(frame.FrameType.max_push_id, &.{9});
    try expectControlError(&w, error.InvalidId, .id_error);
}

test "control stream: decreasing MAX_PUSH_ID does not lower the limit" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.max_push_id, &.{10});
    _ = try conn.processControlBytes(w.bytes());

    var w2: ControlWire = .{};
    try w2.raw(frame.FrameType.max_push_id, &.{3});
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(w2.bytes()));
    try std.testing.expectEqual(@as(?u64, 10), conn.max_push_id);
}

test "control stream: increasing GOAWAY ID is H3_ID_ERROR (§5.2)" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.goaway, &.{8});
    try w.raw(frame.FrameType.goaway, &.{8}); // equal: allowed
    try w.raw(frame.FrameType.goaway, &.{4}); // decreasing: allowed
    try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    try std.testing.expectEqual(@as(?u64, 4), conn.peer_goaway_id);

    try w.raw(frame.FrameType.goaway, &.{5});
    try expectControlError(&w, error.InvalidId, .id_error);
}

test "control stream: CANCEL_PUSH for an unpromised push ID is H3_ID_ERROR (§7.2.3)" {
    // No push has been promised yet.
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.max_push_id, &.{10});
    try w.raw(frame.FrameType.cancel_push, &.{0});
    try expectControlError(&w, error.InvalidId, .id_error);

    // Push ID 0 promised; cancelling it is fine, cancelling 1 is not.
    var conn: DefaultConn = .{};
    var setup: ControlWire = .{};
    try setup.settings(.{});
    try setup.raw(frame.FrameType.max_push_id, &.{10});
    _ = try conn.processControlBytes(setup.bytes());
    try std.testing.expectEqual(@as(u64, 0), try conn.allocatePushId());

    var ok: ControlWire = .{};
    try ok.raw(frame.FrameType.cancel_push, &.{0});
    try std.testing.expectEqual(ok.len, try conn.processControlBytes(ok.bytes()));

    var bad: ControlWire = .{};
    try bad.raw(frame.FrameType.cancel_push, &.{1});
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(bad.bytes()));
}

/// A connection that has received SETTINGS and MAX_PUSH_ID 10.
fn pushEnabledConn() !DefaultConn {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.max_push_id, &.{10});
    _ = try conn.processControlBytes(w.bytes());
    return conn;
}

fn expectCancelPush(conn: *DefaultConn, push_id: u8, accepted: bool) !void {
    var w: ControlWire = .{};
    try w.raw(frame.FrameType.cancel_push, &.{push_id});
    if (accepted) {
        try std.testing.expectEqual(w.len, try conn.processControlBytes(w.bytes()));
    } else {
        try std.testing.expectError(error.InvalidId, conn.processControlBytes(w.bytes()));
    }
}

/// Queue a promise with the `:scheme` and `:authority` it needs.
fn addTestPush(res: *Response, method: []const u8, path: []const u8) *PushPromise {
    const p = res.addPush(method, path) catch unreachable;
    p.headers.add(":scheme", "https") catch unreachable;
    p.headers.add(":authority", "host") catch unreachable;
    return p;
}

/// The same promise, built directly.
fn testPromise(path: []const u8) !PushPromise {
    var p: PushPromise = .{ .method = "GET", .path = path, .headers = .{} };
    try p.headers.add(":scheme", "https");
    try p.headers.add(":authority", "host");
    return p;
}

fn oversizedThenSmallPushHandler(req: *const Request, res: *Response) void {
    _ = req;
    res.status = 200;
    res.body = "main";
    _ = addTestPush(res, "GET", "/" ++ @as([200]u8, @splat('a')));
    _ = addTestPush(res, "GET", "/b");
}

test "control stream: CANCEL_PUSH is accepted for an ID from allocatePushId alone" {
    var conn = try pushEnabledConn();
    try std.testing.expectEqual(@as(u64, 0), try conn.allocatePushId());
    try expectCancelPush(&conn, 0, true);
}

test "processRequest: a push that cannot be promised does not use up a push ID" {
    var conn = try pushEnabledConn();
    conn.peer_settings.max_field_section_size = 250;
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [1024]u8 = undefined;
    _ = try conn.processRequest(in_buf[0..in_len], &out_buf, oversizedThenSmallPushHandler);

    // Only the second push was promised, with ID 0.
    try std.testing.expectEqual(@as(u64, 1), conn.next_push_id);
    try expectCancelPush(&conn, 0, true);
    try expectCancelPush(&conn, 1, false);
}

test "processRequest: promises in a failed response are not counted as sent" {
    var conn = try pushEnabledConn();
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    // Room for the PUSH_PROMISE but not for the response after it.
    const promise = try testPromise("/style.css");
    var out_buf: [128]u8 = undefined;
    const promise_len = try conn.buildPushPromise(0, &promise, &out_buf);
    try std.testing.expectError(
        error.BufferTooSmall,
        conn.processRequest(in_buf[0..in_len], out_buf[0..promise_len], pushHandler),
    );
    try std.testing.expectEqual(@as(u64, 0), conn.next_push_id);
    try expectCancelPush(&conn, 0, false);
}

test "control stream: an error is sticky and later frames are not applied" {
    var conn = try pushEnabledConn();
    var bad: ControlWire = .{};
    try bad.raw(frame.FrameType.max_push_id, &.{9});
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(bad.bytes()));

    var good: ControlWire = .{};
    try good.raw(frame.FrameType.max_push_id, &.{20});
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(good.bytes()));
    try std.testing.expectError(error.InvalidId, conn.processControlBytes(""));
    try std.testing.expectEqual(@as(?u64, 10), conn.max_push_id);
}

test "control stream: single-varint payload with trailing bytes is H3_FRAME_ERROR (§7.1)" {
    const types = [_]u64{ frame.FrameType.goaway, frame.FrameType.cancel_push, frame.FrameType.max_push_id };
    for (types) |t| {
        var w: ControlWire = .{};
        try w.settings(.{});
        try w.raw(t, &.{ 0x00, 0x00 });
        try expectControlError(&w, error.InvalidFrame, .frame_error);
    }
}

test "control stream: empty single-varint payload is H3_FRAME_ERROR (§7.1)" {
    const types = [_]u64{ frame.FrameType.goaway, frame.FrameType.cancel_push, frame.FrameType.max_push_id };
    for (types) |t| {
        var w: ControlWire = .{};
        try w.settings(.{});
        try w.raw(t, &.{});
        try expectControlError(&w, error.InvalidFrame, .frame_error);
    }
}

test "control stream: HTTP/2 setting identifiers are H3_SETTINGS_ERROR (§7.2.4.1)" {
    for ([_]u8{ 0x00, 0x02, 0x03, 0x04, 0x05 }) |id| {
        var w: ControlWire = .{};
        try w.raw(frame.FrameType.settings, &.{ id, 0x01 });
        try expectControlError(&w, error.InvalidSettings, .settings_error);
    }
}

test "control stream: duplicate setting identifier is H3_SETTINGS_ERROR (§7.2.4)" {
    const id: u8 = @intCast(settings_mod.SettingId.qpack_blocked_streams);
    var w: ControlWire = .{};
    try w.raw(frame.FrameType.settings, &.{ id, 0x01, id, 0x02 });
    try expectControlError(&w, error.InvalidSettings, .settings_error);
}

test "control stream: truncated SETTINGS payload is H3_FRAME_ERROR (§7.1)" {
    const id: u8 = @intCast(settings_mod.SettingId.max_field_section_size);
    var w: ControlWire = .{};
    try w.raw(frame.FrameType.settings, &.{id}); // identifier, no value
    try expectControlError(&w, error.InvalidFrame, .frame_error);
}

test "controlErrorCode: every control error maps to its RFC 9114 code" {
    const cases = [_]struct { err: ControlError, code: H3Error }{
        .{ .err = error.MissingSettings, .code = .missing_settings },
        .{ .err = error.DuplicateSettings, .code = .frame_unexpected },
        .{ .err = error.UnexpectedFrame, .code = .frame_unexpected },
        .{ .err = error.InvalidFrame, .code = .frame_error },
        .{ .err = error.InvalidSettings, .code = .settings_error },
        .{ .err = error.InvalidId, .code = .id_error },
        .{ .err = error.SettingsTooLarge, .code = .excessive_load },
        .{ .err = error.PriorityUpdateTooLarge, .code = .excessive_load },
    };
    for (cases) |c| try std.testing.expectEqual(c.code, controlErrorCode(c.err));
}

// -- helpers for request-processing tests ------------------------------------

fn okHandler(req: *const Request, res: *Response) void {
    _ = req;
    res.status = 200;
    res.body = "OK";
}

fn echoMethodHandler(req: *const Request, res: *Response) void {
    res.status = 200;
    res.body = req.method;
}

fn echoBodyHandler(req: *const Request, res: *Response) void {
    res.status = 200;
    res.body = req.body;
}

fn echoPathHandler(req: *const Request, res: *Response) void {
    res.status = 200;
    res.body = req.path;
}

fn echoQueryHandler(req: *const Request, res: *Response) void {
    res.status = 200;
    res.body = req.query;
}

fn notFoundHandler(req: *const Request, res: *Response) void {
    _ = req;
    res.status = 404;
    res.body = "not found";
}

fn pushHandler(req: *const Request, res: *Response) void {
    _ = req;
    res.status = 200;
    res.body = "main";
    _ = addTestPush(res, "GET", "/style.css");
}

/// Build a minimal QPACK-encoded request stream into buf.
/// Returns bytes written.
fn buildRequestStream(
    method: []const u8,
    path: []const u8,
    body: []const u8,
    buf: []u8,
) !usize {
    var qpack_buf: [512]u8 = undefined;
    var fields_buf: [8]QpackField = undefined;
    var fc: usize = 0;
    fields_buf[fc] = .{ .name = ":method", .value = method };
    fc += 1;
    fields_buf[fc] = .{ .name = ":path", .value = path };
    fc += 1;
    fields_buf[fc] = .{ .name = ":scheme", .value = "https" };
    fc += 1;
    fields_buf[fc] = .{ .name = ":authority", .value = "host" };
    fc += 1;
    const ql = try qpack_enc.encode(fields_buf[0..fc], &qpack_buf, null);

    var pos: usize = 0;
    pos += try frame.writeHeader(buf[pos..], frame.FrameType.headers, ql);
    @memcpy(buf[pos .. pos + ql], qpack_buf[0..ql]);
    pos += ql;

    if (body.len > 0) {
        pos += try frame.writeHeader(buf[pos..], frame.FrameType.data, body.len);
        @memcpy(buf[pos .. pos + body.len], body);
        pos += body.len;
    }
    return pos;
}

/// Parse a QPACK header block from a HEADERS frame in buf.
/// Returns the number of fields written to out.
fn parseResponseHeaders(
    buf: []const u8,
    out: []QpackField,
    strings: []u8,
) !usize {
    const hdr = try frame.parseHeader(buf);
    const payload_start = hdr.header_len;
    const payload_len: usize = @intCast(hdr.payload_len);
    return try qpack_dec.decode(
        buf[payload_start .. payload_start + payload_len],
        out,
        strings,
        null,
    );
}

test "Connection.processRequest: GET → 200 + body" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/hello", "", &in_buf);

    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, okHandler);

    // Parse the response HEADERS frame.
    var resp_fields: [16]QpackField = undefined;
    var resp_strings: [512]u8 = undefined;
    const fc = try parseResponseHeaders(out_buf[0..out_len], &resp_fields, &resp_strings);

    var status: ?[]const u8 = null;
    for (resp_fields[0..fc]) |f| {
        if (std_.mem.eql(u8, f.name, ":status")) status = f.value;
    }
    try std_.testing.expectEqualStrings("200", status.?);

    // Parse the DATA frame following the HEADERS frame.
    const h_hdr = try frame.parseHeader(out_buf[0..out_len]);
    const headers_end = h_hdr.header_len + @as(usize, @intCast(h_hdr.payload_len));
    const d_hdr = try frame.parseHeader(out_buf[headers_end..out_len]);
    try std_.testing.expectEqual(frame.FrameType.data, d_hdr.frame_type);
    const data_start = headers_end + d_hdr.header_len;
    const data_end = data_start + @as(usize, @intCast(d_hdr.payload_len));
    try std_.testing.expectEqualStrings("OK", out_buf[data_start..data_end]);
}

test "Connection.processRequest: handler sees request priority" {
    const Capture = struct {
        var seen: ?server_types.Priority = null;

        fn handle(req: *const Request, _: *Response) void {
            seen = req.priority();
        }
    };
    const Case = struct {
        values: []const []const u8,
        expected: server_types.Priority = .{},
    };
    const cases = [_]Case{
        .{ .values = &.{} },
        .{ .values = &.{ "u=6", "i, u=2" }, .expected = .{ .urgency = 2, .incremental = true } },
        .{ .values = &.{ "u=2, i", "u=9, i=?0" } },
        .{ .values = &.{ "u=2", "x=(?" } },
    };
    var conn: DefaultConn = .{};
    for (cases) |case| {
        var fields: [6]QpackField = undefined;
        fields[0..4].* = .{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":path", .value = "/" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "host" },
        };
        for (case.values, fields[4 .. 4 + case.values.len]) |value, *field| {
            field.* = .{ .name = "priority", .value = value };
        }
        var block: [256]u8 = undefined;
        const n = try qpack_enc.encode(fields[0 .. 4 + case.values.len], &block, null);
        var in_buf: [512]u8 = undefined;
        var writer: FrameWriter = .{ .buf = &in_buf };
        try writer.add(frame.FrameType.headers, block[0..n]);
        var out_buf: [256]u8 = undefined;
        Capture.seen = null;
        _ = try conn.processRequest(writer.bytes(), &out_buf, Capture.handle);
        try std.testing.expectEqual(@as(?server_types.Priority, case.expected), Capture.seen);
    }
}

test "Connection.processRequest: path with query string" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    const S = struct {
        var captured_path: []const u8 = "";
        var captured_query: []const u8 = "";
        fn h(req: *const Request, res: *Response) void {
            captured_path = req.path;
            captured_query = req.query;
            res.status = 200;
        }
    };

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/search?q=zig", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    _ = try conn.processRequest(in_buf[0..in_len], &out_buf, S.h);

    try std_.testing.expectEqualStrings("/search", S.captured_path);
    try std_.testing.expectEqualStrings("q=zig", S.captured_query);
}

test "Connection.processRequest: POST with body reaches handler" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var in_buf: [512]u8 = undefined;
    const in_len = try buildRequestStream("POST", "/echo", "hello body", &in_buf);
    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, echoBodyHandler);

    const h_hdr = try frame.parseHeader(out_buf[0..out_len]);
    const headers_end = h_hdr.header_len + @as(usize, @intCast(h_hdr.payload_len));
    const d_hdr = try frame.parseHeader(out_buf[headers_end..out_len]);
    const data_start = headers_end + d_hdr.header_len;
    const data_end = data_start + @as(usize, @intCast(d_hdr.payload_len));
    try std_.testing.expectEqualStrings("hello body", out_buf[data_start..data_end]);
}

test "Connection.processRequest: 404 response encodes correct :status" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/nope", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, notFoundHandler);

    var resp_fields: [16]QpackField = undefined;
    var resp_strings: [512]u8 = undefined;
    const fc = try parseResponseHeaders(out_buf[0..out_len], &resp_fields, &resp_strings);

    var status: ?[]const u8 = null;
    for (resp_fields[0..fc]) |f| {
        if (std.mem.eql(u8, f.name, ":status")) status = f.value;
    }
    try std_.testing.expectEqualStrings("404", status.?);
}

test "Connection.processRequest: empty body → no DATA frame" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    const S = struct {
        fn h(req: *const Request, res: *Response) void {
            _ = req;
            res.status = 204; // No Content — intentionally no body
        }
    };

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("DELETE", "/item/1", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, S.h);

    // Only one frame in the response — the HEADERS frame. No DATA frame.
    const h_hdr = try frame.parseHeader(out_buf[0..out_len]);
    const total = h_hdr.header_len + @as(usize, @intCast(h_hdr.payload_len));
    try std_.testing.expectEqual(out_len, total);
    try std_.testing.expectEqual(frame.FrameType.headers, h_hdr.frame_type);
}

test "Connection.processRequest: response headers forwarded" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    const S = struct {
        fn h(req: *const Request, res: *Response) void {
            _ = req;
            res.status = 200;
            res.headers.add("content-type", "application/json") catch unreachable;
            res.body = "{}";
        }
    };

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/api", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, S.h);

    var resp_fields: [16]QpackField = undefined;
    var resp_strings: [512]u8 = undefined;
    const fc = try parseResponseHeaders(out_buf[0..out_len], &resp_fields, &resp_strings);

    var ct: ?[]const u8 = null;
    for (resp_fields[0..fc]) |f| {
        if (std_.mem.eql(u8, f.name, "content-type")) ct = f.value;
    }
    try std_.testing.expectEqualStrings("application/json", ct.?);
}

test "Connection.allocatePushId: sequential, respects max_push_id" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    // No MAX_PUSH_ID yet.
    try std_.testing.expectError(error.PushNotAllowed, conn.allocatePushId());

    conn.max_push_id = 2; // IDs 0, 1, 2 allowed.
    try std_.testing.expectEqual(@as(u64, 0), try conn.allocatePushId());
    try std_.testing.expectEqual(@as(u64, 1), try conn.allocatePushId());
    try std_.testing.expectEqual(@as(u64, 2), try conn.allocatePushId());
    try std_.testing.expectError(error.PushNotAllowed, conn.allocatePushId());
}

test "Connection.buildPushPromise: produces valid PUSH_PROMISE frame" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};

    const p = try testPromise("/style.css");
    var buf: [256]u8 = undefined;
    const n = try conn.buildPushPromise(7, &p, &buf);

    const hdr = try frame.parseHeader(buf[0..n]);
    try std_.testing.expectEqual(frame.FrameType.push_promise, hdr.frame_type);

    const payload_start = hdr.header_len;
    const payload_len: usize = @intCast(hdr.payload_len);
    const parsed = try push_mod.parsePushPromise(buf[payload_start .. payload_start + payload_len]);
    try std_.testing.expectEqual(@as(u64, 7), parsed.push_id);

    // Decode the QPACK header block and check :method + :path.
    var resp_fields: [8]QpackField = undefined;
    var resp_strings: [256]u8 = undefined;
    const fc = try qpack_dec.decode(parsed.header_block, &resp_fields, &resp_strings, null);
    var has_method = false;
    var has_path = false;
    for (resp_fields[0..fc]) |f| {
        if (std_.mem.eql(u8, f.name, ":method") and std_.mem.eql(u8, f.value, "GET")) has_method = true;
        if (std_.mem.eql(u8, f.name, ":path") and std_.mem.eql(u8, f.value, "/style.css")) has_path = true;
    }
    try std_.testing.expect(has_method);
    try std_.testing.expect(has_path);
}

test "Connection.processRequest: push promises emitted when max_push_id set" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};
    conn.max_push_id = 10;

    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/index.html", "", &in_buf);
    var out_buf: [1024]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, pushHandler);

    // First frame should be a PUSH_PROMISE.
    const first_hdr = try frame.parseHeader(out_buf[0..out_len]);
    try std_.testing.expectEqual(frame.FrameType.push_promise, first_hdr.frame_type);

    // Second frame should be HEADERS (response).
    const push_end = first_hdr.header_len + @as(usize, @intCast(first_hdr.payload_len));
    const second_hdr = try frame.parseHeader(out_buf[push_end..out_len]);
    try std_.testing.expectEqual(frame.FrameType.headers, second_hdr.frame_type);
}

test "Connection.initiateShutdown: GOAWAY drains, rejects late streams, closes after finishShutdown" {
    const std_ = @import("std");
    var conn: DefaultConn = .{};
    try conn.requestStarted(0);
    var buf: [16]u8 = undefined;
    const n = try conn.initiateShutdown(4, &buf);

    const hdr = try frame.parseHeader(buf[0..n]);
    try std_.testing.expectEqual(frame.FrameType.goaway, hdr.frame_type);
    try std_.testing.expect(conn.isDraining());
    try std_.testing.expectError(error.RequestRejected, conn.requestStarted(4));
    try std_.testing.expectError(error.ShutdownError, conn.requestStarted(1));
    try std_.testing.expectError(error.ShutdownError, conn.initiateShutdown(6, &buf));
    try std_.testing.expectError(error.ShutdownError, conn.initiateShutdown(8, &buf));

    try conn.finishShutdown();
    try std_.testing.expect(!conn.isClosed());
    conn.requestFinished();
    try std_.testing.expect(conn.isClosed());
}

test "Connection.allocatePushId: no push IDs at or above the client's GOAWAY (§5.2)" {
    var conn: DefaultConn = .{};
    var w: ControlWire = .{};
    try w.settings(.{});
    try w.raw(frame.FrameType.max_push_id, &.{10});
    try w.raw(frame.FrameType.goaway, &.{2});
    _ = try conn.processControlBytes(w.bytes());
    try std.testing.expectEqual(@as(u64, 0), try conn.allocatePushId());
    try std.testing.expectEqual(@as(u64, 1), try conn.allocatePushId());
    try std.testing.expectError(error.PushNotAllowed, conn.allocatePushId());
}

// ---- Regression tests: request header overflow (#4) -----------------------

/// Build a request stream (HEADERS frame only) with the request pseudo-headers and
/// `n_regular` regular header fields named "x-h<i>".
fn buildRequestWithHeaders(n_regular: usize, buf: []u8) !usize {
    var names: [server_types.MAX_HEADERS + 8][8]u8 = undefined;
    var fields_buf: [server_types.MAX_HEADERS + 8]QpackField = undefined;
    const pseudo = requestFields();
    fields_buf[0..pseudo.len].* = pseudo;
    var fc: usize = pseudo.len;
    for (0..n_regular) |i| {
        const name = try std.fmt.bufPrint(&names[i], "x-h{d}", .{i});
        fields_buf[fc] = .{ .name = name, .value = "v" };
        fc += 1;
    }
    var qpack_buf: [2048]u8 = undefined;
    const ql = try qpack_enc.encode(fields_buf[0..fc], &qpack_buf, null);

    var pos: usize = try frame.writeHeader(buf, frame.FrameType.headers, ql);
    @memcpy(buf[pos .. pos + ql], qpack_buf[0..ql]);
    pos += ql;
    return pos;
}

const HeaderCountHandler = struct {
    var calls: usize = 0;
    var header_count: usize = 0;
    fn h(req: *const Request, res: *Response) void {
        calls += 1;
        header_count = req.headers.items().len;
        res.status = 200;
    }
};

test "Connection.processRequest: 65 regular request headers returns TooManyHeaders (#4)" {
    // The 4 pseudo-headers and 65 regular fields exceed the decoder's
    // 68-field cap.
    var conn: Connection(.{ .max_header_fields = max_header_fields_limit }) = .{};
    var in_buf: [2048]u8 = undefined;
    const in_len = try buildRequestWithHeaders(server_types.MAX_HEADERS + 1, &in_buf);
    var out_buf: [512]u8 = undefined;

    HeaderCountHandler.calls = 0;
    try std.testing.expectError(
        error.TooManyHeaders,
        conn.processRequest(in_buf[0..in_len], &out_buf, HeaderCountHandler.h),
    );
    try std.testing.expectEqual(@as(usize, 0), HeaderCountHandler.calls);
}

test "Connection.processRequest: 64 regular request headers are accepted (#4)" {
    var conn: Connection(.{ .max_header_fields = max_header_fields_limit }) = .{};
    var in_buf: [2048]u8 = undefined;
    const in_len = try buildRequestWithHeaders(server_types.MAX_HEADERS, &in_buf);
    var out_buf: [512]u8 = undefined;

    HeaderCountHandler.calls = 0;
    _ = try conn.processRequest(in_buf[0..in_len], &out_buf, HeaderCountHandler.h);
    try std.testing.expectEqual(@as(usize, 1), HeaderCountHandler.calls);
    try std.testing.expectEqual(@as(usize, server_types.MAX_HEADERS), HeaderCountHandler.header_count);
}

test "Connection.processRequest: 65 request headers with default config returns TooManyHeaders (#4, #31)" {
    // Default max_header_fields (64) stops the QPACK decoder first. That is
    // still a header-count overflow, not a malformed block.
    var conn: DefaultConn = .{};
    var in_buf: [2048]u8 = undefined;
    const in_len = try buildRequestWithHeaders(server_types.MAX_HEADERS + 1, &in_buf);
    var out_buf: [512]u8 = undefined;

    HeaderCountHandler.calls = 0;
    try std.testing.expectError(
        error.TooManyHeaders,
        conn.processRequest(in_buf[0..in_len], &out_buf, HeaderCountHandler.h),
    );
    try std.testing.expectEqual(@as(usize, 0), HeaderCountHandler.calls);
}

// ---- Regression tests: QPACK and header-limit cleanups (#31) --------------

test "Connection.processRequest: one field over max_header_fields returns TooManyHeaders (#31)" {
    // 4 pseudo-headers + 61 regular = 65 field lines, one more than the
    // default max_header_fields. This used to surface as InvalidHeaders.
    var conn: DefaultConn = .{};
    var in_buf: [2048]u8 = undefined;
    const in_len = try buildRequestWithHeaders(61, &in_buf);
    var out_buf: [512]u8 = undefined;

    HeaderCountHandler.calls = 0;
    try std.testing.expectError(
        error.TooManyHeaders,
        conn.processRequest(in_buf[0..in_len], &out_buf, HeaderCountHandler.h),
    );
    try std.testing.expectEqual(@as(usize, 0), HeaderCountHandler.calls);

    // 64 field lines fit.
    const ok_len = try buildRequestWithHeaders(60, &in_buf);
    _ = try conn.processRequest(in_buf[0..ok_len], &out_buf, HeaderCountHandler.h);
    try std.testing.expectEqual(@as(usize, 60), HeaderCountHandler.header_count);
}

test "Connection.processRequest: malformed header block still returns InvalidHeaders (#31)" {
    var conn: DefaultConn = .{};
    // HEADERS frame whose block indexes static entry 99, past the table.
    const block = [_]u8{ 0x00, 0x00, 0xff, 0x24 };
    var in_buf: [16]u8 = undefined;
    const n = try frame.writeHeader(&in_buf, frame.FrameType.headers, block.len);
    @memcpy(in_buf[n..][0..block.len], &block);
    var out_buf: [512]u8 = undefined;
    try std.testing.expectError(
        error.InvalidHeaders,
        conn.processRequest(in_buf[0 .. n + block.len], &out_buf, okHandler),
    );
}

/// Fill `headers` with `n` fields named "x-h<i>" whose names live in `names`.
fn fillHeaders(headers: *server_types.Headers, names: *[server_types.MAX_HEADERS][8]u8, n: usize) !void {
    for (0..n) |i| try headers.add(try std.fmt.bufPrint(&names[i], "x-h{d}", .{i}), "v");
}

test "Connection.processRequest: response with MAX_HEADERS headers plus :status is sent (#31)" {
    const S = struct {
        var names: [server_types.MAX_HEADERS][8]u8 = undefined;
        fn h(req: *const Request, res: *Response) void {
            _ = req;
            res.status = 200;
            fillHeaders(&res.headers, &names, server_types.MAX_HEADERS) catch unreachable;
        }
    };

    var conn: DefaultConn = .{};
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [2048]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, S.h);

    var resp_fields: [max_response_fields]QpackField = undefined;
    var resp_strings: [1024]u8 = undefined;
    const fc = try parseResponseHeaders(out_buf[0..out_len], &resp_fields, &resp_strings);
    try std.testing.expectEqual(@as(usize, server_types.MAX_HEADERS + 1), fc);
    try std.testing.expectEqualStrings(":status", resp_fields[0].name);
    try std.testing.expectEqualStrings("200", resp_fields[0].value);
    try std.testing.expectEqualStrings("x-h63", resp_fields[fc - 1].name);
}

test "Connection.buildPushPromise: MAX_HEADERS push headers plus :method and :path (#31)" {
    var conn: DefaultConn = .{};
    // `:scheme` and `:authority` take two of the MAX_HEADERS slots.
    var p = try testPromise("/style.css");
    var names: [server_types.MAX_HEADERS][8]u8 = undefined;
    try fillHeaders(&p.headers, &names, server_types.MAX_HEADERS - 2);

    var buf: [2048]u8 = undefined;
    const n = try conn.buildPushPromise(3, &p, &buf);

    const hdr = try frame.parseHeader(buf[0..n]);
    const payload_len: usize = @intCast(hdr.payload_len);
    const parsed = try push_mod.parsePushPromise(buf[hdr.header_len .. hdr.header_len + payload_len]);
    var fields: [max_push_promise_fields]QpackField = undefined;
    var strings: [1024]u8 = undefined;
    const fc = try qpack_dec.decode(parsed.header_block, &fields, &strings, null);
    try std.testing.expectEqual(@as(usize, server_types.MAX_HEADERS + 2), fc);
    try std.testing.expectEqualStrings(":method", fields[0].name);
    try std.testing.expectEqualStrings(":path", fields[1].name);
    try std.testing.expectEqualStrings("x-h61", fields[fc - 1].name);
}

test "Connection.processRequest: Headers.len past MAX_HEADERS returns BufferTooSmall (#31)" {
    // A handler that sets headers.len directly must not make the encoder
    // scratch write past enc_fields.
    const S = struct {
        fn h(req: *const Request, res: *Response) void {
            _ = req;
            res.status = 200;
            res.headers.add("x", "y") catch unreachable;
            res.headers.len = server_types.MAX_HEADERS + 1;
        }
    };
    var conn: DefaultConn = .{};
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [2048]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, conn.processRequest(in_buf[0..in_len], &out_buf, S.h));
}

test "Connection.buildPushPromise: Headers.len past MAX_HEADERS returns BufferTooSmall (#31)" {
    var conn: DefaultConn = .{};
    var p: PushPromise = .{ .method = "GET", .path = "/style.css", .headers = .{} };
    try p.headers.add("x", "y");
    p.headers.len = server_types.MAX_HEADERS + 1;
    var buf: [2048]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, conn.buildPushPromise(1, &p, &buf));
}

test "Connection.processRequest: 2^62-1 HEADERS length is rejected without overflow (#2)" {
    // HEADERS frame claiming a 2^62-1 byte payload. The length used to be
    // @intCast to usize before being compared, which panics on 32-bit targets.
    // It is now refused from the frame header by max_request_header_block (#6).
    var conn: DefaultConn = .{};
    var in_buf: [16]u8 = undefined;
    const n = try frame.writeHeader(&in_buf, frame.FrameType.headers, (1 << 62) - 1);
    var out_buf: [512]u8 = undefined;
    try std.testing.expectError(error.HeaderBlockTooLarge, conn.processRequest(in_buf[0..n], &out_buf, okHandler));
}

test "Connection.processControlBytes: 2^62-1 frame length is rejected without overflow (#2)" {
    // The length must not be cast to usize before it is checked (32-bit
    // targets). A SETTINGS frame this large is now refused from its header.
    var conn: DefaultConn = .{};
    var buf: [16]u8 = undefined;
    const n = try frame.writeHeader(&buf, frame.FrameType.settings, (1 << 62) - 1);
    try std.testing.expectError(error.SettingsTooLarge, conn.processControlBytes(buf[0..n]));
    try std.testing.expect(!conn.peer_settings_received);
}

// ---- Regression tests: request-stream frame handling (#6) ------------------

/// Appends HTTP/3 frames to a fixed buffer for request-stream tests.
const FrameWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn add(w: *FrameWriter, frame_type: u64, payload: []const u8) !void {
        w.pos += try frame.writeHeader(w.buf[w.pos..], frame_type, payload.len);
        @memcpy(w.buf[w.pos..][0..payload.len], payload);
        w.pos += payload.len;
    }

    /// A HEADERS frame carrying :method, :path, :scheme and :authority.
    fn addRequestHeaders(w: *FrameWriter, method: []const u8, path: []const u8) !void {
        const fields = [_]QpackField{
            .{ .name = ":method", .value = method },
            .{ .name = ":path", .value = path },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "host" },
        };
        var block: [256]u8 = undefined;
        const n = try qpack_enc.encode(&fields, &block, null);
        try w.add(frame.FrameType.headers, block[0..n]);
    }

    /// A trailing HEADERS frame (trailer section) with one field.
    fn addTrailers(w: *FrameWriter, name: []const u8, value: []const u8) !void {
        const fields = [_]QpackField{.{ .name = name, .value = value }};
        try w.addFields(&fields);
    }

    fn addFields(w: *FrameWriter, fields: []const QpackField) !void {
        var block: [256]u8 = undefined;
        const n = try qpack_enc.encode(fields, &block, null);
        try w.add(frame.FrameType.headers, block[0..n]);
    }

    fn bytes(w: *const FrameWriter) []const u8 {
        return w.buf[0..w.pos];
    }
};

/// Reserved GREASE code — RFC 9114 §7.2.4.1 and §7.2.8.
fn greaseCode(n: u64) u64 {
    return 0x1f * n + 0x21;
}

/// Records the request body the handler saw.
const BodyCapture = struct {
    var calls: usize = 0;
    var body: [256]u8 = undefined;
    var body_len: usize = 0;

    fn reset() void {
        calls = 0;
        body_len = 0;
    }

    fn h(req: *const Request, res: *Response) void {
        calls += 1;
        body_len = @min(req.body.len, body.len);
        @memcpy(body[0..body_len], req.body[0..body_len]);
        res.status = 200;
    }

    fn seen() []const u8 {
        return body[0..body_len];
    }
};

test "Connection.processRequest: body split across three DATA frames is joined (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "hello, ");
    try w.add(frame.FrameType.data, "multi-frame ");
    try w.add(frame.FrameType.data, "world");

    var out_buf: [512]u8 = undefined;
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("hello, multi-frame world", BodyCapture.seen());
}

test "Connection.processRequest: multi-frame body is echoed back whole (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/echo");
    try w.add(frame.FrameType.data, "abc");
    try w.add(frame.FrameType.data, ""); // empty DATA frames are legal
    try w.add(frame.FrameType.data, "def");

    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(w.bytes(), &out_buf, echoBodyHandler);
    const h_hdr = try frame.parseHeader(out_buf[0..out_len]);
    const headers_end = h_hdr.header_len + @as(usize, @intCast(h_hdr.payload_len));
    const d_hdr = try frame.parseHeader(out_buf[headers_end..out_len]);
    const data_start = headers_end + d_hdr.header_len;
    try std.testing.expectEqualStrings("abcdef", out_buf[data_start..out_len]);
}

test "Connection.processRequest: unknown and grease frames are skipped (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    // Unknown frames may come before, between and after the message frames
    // — RFC 9114 §4.1, §9.
    try w.add(greaseCode(0), "before headers");
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "one ");
    try w.add(greaseCode(1), "grease");
    try w.add(frame.FrameType.data, "two ");
    try w.add(greaseCode(0x1234_5678), ""); // 8-byte type varint, empty payload
    try w.add(0x2f, "unassigned type");
    try w.add(frame.FrameType.data, "three");
    try w.add(greaseCode(7), "after body");

    var out_buf: [512]u8 = undefined;
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("one two three", BodyCapture.seen());
}

test "Connection.processRequest: HEADERS, DATA, trailing HEADERS (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "part 1, ");
    try w.add(frame.FrameType.data, "part 2");
    try w.add(greaseCode(2), "x");
    try w.addTrailers("x-checksum", "abc123");
    try w.add(greaseCode(3), "unknown frames may follow trailers");

    var out_buf: [512]u8 = undefined;
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("part 1, part 2", BodyCapture.seen());
}

test "Connection.processRequest: trailers with no body (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("GET", "/");
    try w.addTrailers("x-trailer", "v");

    var out_buf: [512]u8 = undefined;
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("", BodyCapture.seen());
}

test "request validation #38: trailers are decoded and checked before dispatch" {
    const Capture = struct {
        const method = "REPORTREPORTREPORT";
        const path = "/aaaaaaaaaaaaaaaa";
        const accept = "text/aaaaaaaaaaaaaaaa";
        var intact: bool = false;

        fn handle(req: *const Request, res: *Response) void {
            intact = std.mem.eql(u8, method, req.method) and
                std.mem.eql(u8, path, req.path) and
                std.mem.eql(u8, accept, req.headers.get("accept") orelse "");
            BodyCapture.h(req, res);
        }
    };
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    var fields = requestFields() ++ [_]QpackField{.{ .name = "accept", .value = Capture.accept }};
    fields[0].value = Capture.method;
    fields[1].value = Capture.path;
    try w.addFields(&fields);
    try w.add(frame.FrameType.data, "body");
    const before_trailers = w.pos;

    // A QPACK prefix requires both a Required Insert Count and a Delta Base.
    try w.add(frame.FrameType.headers, &.{0x00});
    BodyCapture.reset();
    try std.testing.expectError(error.InvalidHeaders, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);

    for ([_][]const u8{ ":path", "content-length", "Content-Length" }) |name| {
        w.pos = before_trailers;
        try w.addTrailers(name, "4");
        try std.testing.expectError(error.InvalidFrame, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
        try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
    }

    w.pos = before_trailers;
    // A Huffman-decoded trailer long enough to overwrite the initial fields
    // if it is decoded last into the same string scratch.
    const checksum: [128]u8 = @splat('z');
    try w.addTrailers("x-checksum", &checksum);
    Capture.intact = false;
    _ = try conn.processRequest(w.bytes(), &out_buf, Capture.handle);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("body", BodyCapture.seen());
    try std.testing.expect(Capture.intact);

    w.pos = 0;
    try w.add(frame.FrameType.headers, &.{0x00});
    try w.addTrailers(":path", "/upload");
    BodyCapture.reset();
    try std.testing.expectError(error.InvalidHeaders, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
}

test "request validation #38: Content-Length describes the whole request body" {
    const cases = [_]struct {
        method: []const u8 = "POST",
        body: []const u8 = "abcdef",
        name: []const u8 = "content-length",
        value: []const u8,
        duplicate: ?[]const u8 = null,
        duplicate_name: []const u8 = "content-length",
        valid: bool = false,
    }{
        .{ .value = "6", .valid = true },
        .{ .value = "006", .valid = true },
        .{ .value = "3" },
        .{ .value = "7" },
        .{ .name = "Content-Length", .value = "7" },
        .{ .value = "6", .duplicate = "6" },
        .{ .value = "6", .duplicate = "6", .duplicate_name = "Content-Length" },
        .{ .value = "6", .duplicate = "7" },
        .{ .value = "6, 6" },
        .{ .value = "6, 7" },
        .{ .value = "" },
        .{ .value = "six" },
        .{ .value = "+6" },
        .{ .value = "0_6" },
        .{ .value = "18446744073709551622" }, // 2^64 + 6
        .{ .method = "HEAD", .body = "", .value = "0", .valid = true },
        .{ .method = "HEAD", .body = "", .value = "6" },
        .{ .body = "", .value = "0", .valid = true },
    };
    var conn: DefaultConn = .{};
    var out_buf: [512]u8 = undefined;
    for (cases) |c| {
        var in_buf: [512]u8 = undefined;
        var w: FrameWriter = .{ .buf = &in_buf };
        var fields: [6]QpackField = undefined;
        fields[0..4].* = requestFields();
        fields[0].value = c.method;
        fields[4] = .{ .name = c.name, .value = c.value };
        var field_count: usize = 5;
        if (c.duplicate) |value| {
            fields[5] = .{ .name = c.duplicate_name, .value = value };
            field_count += 1;
        }
        try w.addFields(fields[0..field_count]);
        if (c.body.len > 0) {
            const mid = c.body.len / 2;
            try w.add(frame.FrameType.data, c.body[0..mid]);
            try w.add(frame.FrameType.data, "");
            try w.add(frame.FrameType.data, c.body[mid..]);
        }
        BodyCapture.reset();
        if (c.valid) {
            _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
            try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
            try std.testing.expectEqualStrings(c.body, BodyCapture.seen());
        } else {
            try std.testing.expectError(error.InvalidFrame, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
            try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
        }
    }
}

test "request validation #38: CONNECT tunnel bytes are excluded from Content-Length" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addFields(&.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "host:443" },
        .{ .name = "content-length", .value = "0" },
    });
    try w.add(frame.FrameType.data, "tunnel bytes");
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("tunnel bytes", BodyCapture.seen());
}

test "request validation #38: Huffman scratch exhaustion maps to TooManyHeaders" {
    const value = "aaaaaaaaaaaaaaaa";
    var in_buf: [512]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    // Static pseudo-headers and a static name reference leave only the
    // Huffman value using scratch. Its decoded size is 16 bytes.
    const fields = requestFields();
    const headers = fields[0..3].* ++ [_]QpackField{.{ .name = ":authority", .value = value }};
    try w.addFields(&headers);
    const hdr = try frame.parseHeader(w.bytes());
    try std.testing.expect(hdr.payload_len < 64);

    var tight: Connection(.{ .max_request_header_block = 64, .max_header_string_buf = value.len - 1 }) = .{};
    BodyCapture.reset();
    try std.testing.expectError(error.TooManyHeaders, tight.processRequest(w.bytes(), &out_buf, BodyCapture.h));
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);

    var fits: Connection(.{ .max_request_header_block = 64, .max_header_string_buf = value.len }) = .{};
    _ = try fits.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
}

test "request validation #38: a request at the whole-stream byte limit is accepted" {
    // Static QPACK fields for GET, https, /, and a literal authority value.
    const block = [_]u8{ 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 4, 'h', 'o', 's', 't' };
    const cfg: Config = .{
        .max_request_header_block = block.len,
        .max_request_body_size = 4,
        .max_request_skipped_size = 2,
    };
    var conn: Connection(cfg) = .{};
    var in_buf: [64]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    // Use eight-byte varints for both the HEADERS type and length.
    const prefix = [_]u8{ 0xc0, 0, 0, 0, 0, 0, 0, frame.FrameType.headers, 0xc0, 0, 0, 0, 0, 0, 0, block.len };
    @memcpy(in_buf[0..prefix.len], &prefix);
    @memcpy(in_buf[prefix.len..][0..block.len], &block);
    w.pos = prefix.len + block.len;
    try w.add(frame.FrameType.data, "body");
    try std.testing.expectEqual(16 + cfg.max_request_header_block + cfg.max_request_body_size + cfg.max_request_skipped_size, w.bytes().len);
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);
    try std.testing.expectEqualStrings("body", BodyCapture.seen());
}

test "request validation #38: the advertised field-section limit applies to trailers" {
    const value: [192]u8 = @splat('a');
    const trailer = [_]QpackField{.{ .name = "x-checksum", .value = &value }};
    const limit = fieldSectionSize(&trailer);
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addFields(&requestFields());
    try w.addFields(&trailer);

    conn.init(.{ .max_field_section_size = limit });
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqual(@as(usize, 1), BodyCapture.calls);

    conn.init(.{ .max_field_section_size = limit - 1 });
    BodyCapture.reset();
    try std.testing.expectError(error.HeaderSectionTooLarge, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
}

test "request validation #38: requestErrorCode maps request failures to wire codes" {
    const cases = [_]struct { err: Error, code: u64 }{
        .{ .err = error.InvalidFrame, .code = 0x010e },
        .{ .err = error.InvalidHeaders, .code = 0x0200 },
        .{ .err = error.UnexpectedFrame, .code = 0x0105 },
        .{ .err = error.Incomplete, .code = 0x010d },
        .{ .err = error.TooManyHeaders, .code = 0x0107 },
        .{ .err = error.HeaderSectionTooLarge, .code = 0x0107 },
        .{ .err = error.HeaderBlockTooLarge, .code = 0x0107 },
        .{ .err = error.BodyTooLarge, .code = 0x0107 },
        .{ .err = error.SkippedFramesTooLarge, .code = 0x0107 },
        .{ .err = error.PeerFieldSectionTooLarge, .code = 0x0102 },
        .{ .err = error.BufferTooSmall, .code = 0x0102 },
        .{ .err = error.RequestRejected, .code = 0x010b },
    };
    for (cases) |c| try std.testing.expectEqual(c.code, @backingInt(requestErrorCode(c.err)));
    try std.testing.expectEqual(@as(u64, 0x0201), @backingInt(H3Error.qpack_encoder_stream_error));
    try std.testing.expectEqual(@as(u64, 0x0202), @backingInt(H3Error.qpack_decoder_stream_error));
    try std.testing.expectEqual(null, std.enums.tagName(H3Error, H3Error.qpack_decompression_failed));
}

test "Connection.processRequest: DATA or HEADERS after trailers is FRAME_UNEXPECTED (#6)" {
    var conn: DefaultConn = .{};
    var out_buf: [512]u8 = undefined;
    for ([_]u64{ frame.FrameType.data, frame.FrameType.headers }) |late| {
        var in_buf: [512]u8 = undefined;
        var w: FrameWriter = .{ .buf = &in_buf };
        try w.addRequestHeaders("POST", "/upload");
        try w.add(frame.FrameType.data, "body");
        try w.addTrailers("x-trailer", "v");
        if (late == frame.FrameType.headers) {
            try w.addTrailers("x-again", "v");
        } else {
            try w.add(late, "late");
        }

        BodyCapture.reset();
        try std.testing.expectError(
            error.UnexpectedFrame,
            conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
        );
        try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
    }
}

test "Connection.processRequest: DATA before HEADERS is FRAME_UNEXPECTED (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.add(greaseCode(0), "");
    try w.add(frame.FrameType.data, "too early");
    try w.addRequestHeaders("POST", "/upload");

    var out_buf: [512]u8 = undefined;
    BodyCapture.reset();
    try std.testing.expectError(error.UnexpectedFrame, conn.processRequest(w.bytes(), &out_buf, BodyCapture.h));
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
}

test "Connection.processRequest: forbidden frames including PRIORITY_UPDATE are FRAME_UNEXPECTED" {
    // CANCEL_PUSH, SETTINGS, PUSH_PROMISE (client-sent), GOAWAY, MAX_PUSH_ID,
    // and the HTTP/2 types PRIORITY, PING, WINDOW_UPDATE, CONTINUATION —
    // RFC 9114 §7.2.3–§7.2.8.
    const forbidden = [_]u64{
        0x02,                                    0x03,                                 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d,
        frame.FrameType.priority_update_request, frame.FrameType.priority_update_push,
    };
    var conn: DefaultConn = .{};
    var out_buf: [512]u8 = undefined;
    for (forbidden) |t| {
        for ([_]bool{ false, true }) |before_headers| {
            var in_buf: [512]u8 = undefined;
            var w: FrameWriter = .{ .buf = &in_buf };
            if (before_headers) try w.add(t, "\x00");
            try w.addRequestHeaders("POST", "/upload");
            try w.add(frame.FrameType.data, "body");
            if (!before_headers) try w.add(t, "\x00");

            BodyCapture.reset();
            try std.testing.expectError(
                error.UnexpectedFrame,
                conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
            );
            try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
        }
    }
}

test "Connection.processRequest: forbidden frame is rejected from its header alone (#6)" {
    // A SETTINGS frame announcing a huge payload must not be waited for.
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("GET", "/");
    w.pos += try frame.writeHeader(in_buf[w.pos..], frame.FrameType.settings, 1 << 40);

    var out_buf: [512]u8 = undefined;
    try std.testing.expectError(error.UnexpectedFrame, conn.processRequest(w.bytes(), &out_buf, okHandler));
}

test "Connection.processRequest: truncated final frame returns Incomplete (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "first ");
    try w.add(frame.FrameType.data, "second");
    var out_buf: [512]u8 = undefined;

    // Cut inside the last DATA payload, and inside its frame header.
    const full = w.bytes();
    for ([_]usize{ 1, 7 }) |cut| {
        BodyCapture.reset();
        try std.testing.expectError(
            error.Incomplete,
            conn.processRequest(full[0 .. full.len - cut], &out_buf, BodyCapture.h),
        );
        try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
    }

    // A truncated unknown frame is just as incomplete.
    try w.add(greaseCode(4), "grease payload");
    BodyCapture.reset();
    try std.testing.expectError(
        error.Incomplete,
        conn.processRequest(w.bytes()[0 .. w.pos - 3], &out_buf, BodyCapture.h),
    );
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
}

test "Connection.processRequest: no HEADERS frame returns Incomplete (#6)" {
    var conn: DefaultConn = .{};
    var in_buf: [64]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    var out_buf: [512]u8 = undefined;
    try std.testing.expectError(error.Incomplete, conn.processRequest(w.bytes(), &out_buf, okHandler));
    try w.add(greaseCode(0), "only grease");
    try std.testing.expectError(error.Incomplete, conn.processRequest(w.bytes(), &out_buf, okHandler));
}

test "Connection.processRequest: body at max_request_body_size is accepted (#6)" {
    var conn: Connection(.{ .max_request_body_size = 8 }) = .{};
    var out_buf: [512]u8 = undefined;

    // Exactly the limit, in one frame and in several.
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "12345678");
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqualStrings("12345678", BodyCapture.seen());

    w.pos = 0;
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "123");
    try w.add(frame.FrameType.data, "45");
    try w.add(frame.FrameType.data, "678");
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqualStrings("12345678", BodyCapture.seen());
}

test "Connection.processRequest: body over max_request_body_size returns BodyTooLarge (#6)" {
    var conn: Connection(.{ .max_request_body_size = 8 }) = .{};
    var out_buf: [512]u8 = undefined;

    const cases = [_][]const []const u8{
        &.{"123456789"}, // one frame over the limit
        &.{ "1234", "5678", "9" }, // the third frame crosses it
    };
    for (cases) |chunks| {
        var in_buf: [512]u8 = undefined;
        var w: FrameWriter = .{ .buf = &in_buf };
        try w.addRequestHeaders("POST", "/upload");
        for (chunks) |c| try w.add(frame.FrameType.data, c);

        BodyCapture.reset();
        try std.testing.expectError(
            error.BodyTooLarge,
            conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
        );
        try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
    }
}

test "Connection.processRequest: oversized DATA frame is rejected from its header alone (#6)" {
    // Check the declared length even when the payload is missing.
    // Using 2^62-1 also checks that the
    // length is compared without a usize cast (32-bit targets, #2).
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "small");
    w.pos += try frame.writeHeader(in_buf[w.pos..], frame.FrameType.data, (1 << 62) - 1);

    var out_buf: [512]u8 = undefined;
    try std.testing.expectError(error.BodyTooLarge, conn.processRequest(w.bytes(), &out_buf, okHandler));
}

test "Connection.processRequest: default request size limits (#6)" {
    try std.testing.expectEqual(@as(usize, 64 * 1024), (Config{}).max_request_body_size);
    try std.testing.expectEqual(@as(usize, 16 * 1024), (Config{}).max_request_skipped_size);
    try std.testing.expectEqual(@as(usize, 16 * 1024), (Config{}).max_request_header_block);
}

test "Connection.processRequest: unknown frames and trailers are bounded by max_request_skipped_size (#6)" {
    // Counted: grease (2-byte header + 10), the DATA frame header (2), and
    // grease (3-byte header + 6) = 23. The request's HEADERS frame is free.
    var conn: Connection(.{ .max_request_skipped_size = 23 }) = .{};
    var out_buf: [512]u8 = undefined;

    // Exactly the limit.
    var in_buf: [512]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.add(greaseCode(0), "0123456789");
    try w.addRequestHeaders("POST", "/upload");
    try w.add(frame.FrameType.data, "body");
    try w.add(greaseCode(1), "abcdef");
    BodyCapture.reset();
    _ = try conn.processRequest(w.bytes(), &out_buf, BodyCapture.h);
    try std.testing.expectEqualStrings("body", BodyCapture.seen());

    // One more frame is over.
    try w.add(greaseCode(2), "x");
    BodyCapture.reset();
    try std.testing.expectError(
        error.SkippedFramesTooLarge,
        conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
    );
    try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);

    // Trailers count toward the same limit.
    w.pos = 0;
    try w.addRequestHeaders("POST", "/upload");
    try w.add(greaseCode(0), "0123456789");
    try w.addTrailers("x-checksum", "abc123");
    try std.testing.expectError(
        error.SkippedFramesTooLarge,
        conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
    );
}

test "Connection.processRequest: huge unknown frame or trailers rejected from the header alone (#6)" {
    // Check the skipped-frame limit even when the payload is missing.
    // Using 2^62-1 also checks the length is compared
    // without a usize cast (32-bit targets, #2).
    var conn: DefaultConn = .{};
    var out_buf: [512]u8 = undefined;
    for ([_]u64{ greaseCode(5), frame.FrameType.headers }) |t| {
        var in_buf: [512]u8 = undefined;
        var w: FrameWriter = .{ .buf = &in_buf };
        try w.addRequestHeaders("POST", "/upload");
        try w.add(frame.FrameType.data, "body");
        w.pos += try frame.writeHeader(in_buf[w.pos..], t, (1 << 62) - 1);
        try std.testing.expectError(
            error.SkippedFramesTooLarge,
            conn.processRequest(w.bytes(), &out_buf, okHandler),
        );
    }
}

test "Connection.processRequest: floods of empty frames are bounded (#6)" {
    // An empty frame carries no payload, but its frame header is still read
    // and dropped. 40 empty frames are 80 bytes of frame headers.
    var conn: Connection(.{ .max_request_skipped_size = 64 }) = .{};
    var out_buf: [512]u8 = undefined;
    for ([_]u64{ greaseCode(0), frame.FrameType.data }) |t| {
        var in_buf: [512]u8 = undefined;
        var w: FrameWriter = .{ .buf = &in_buf };
        try w.addRequestHeaders("POST", "/upload");
        for (0..40) |_| try w.add(t, "");
        BodyCapture.reset();
        try std.testing.expectError(
            error.SkippedFramesTooLarge,
            conn.processRequest(w.bytes(), &out_buf, BodyCapture.h),
        );
        try std.testing.expectEqual(@as(usize, 0), BodyCapture.calls);
    }
}

test "Connection.processRequest: header block over max_request_header_block, no payload yet (#6)" {
    // Check the declared block length when only the frame header is present.
    var conn: Connection(.{ .max_request_header_block = 100 }) = .{};
    var out_buf: [512]u8 = undefined;
    var in_buf: [64]u8 = undefined;

    for ([_]u64{ 101, 1 << 40 }) |declared| {
        var w: FrameWriter = .{ .buf = &in_buf };
        try w.add(greaseCode(0), ""); // the limit applies after skipped frames too
        w.pos += try frame.writeHeader(in_buf[w.pos..], frame.FrameType.headers, declared);
        try std.testing.expectError(
            error.HeaderBlockTooLarge,
            conn.processRequest(w.bytes(), &out_buf, okHandler),
        );
    }

    // At the limit, a block still on its way is just Incomplete.
    const n = try frame.writeHeader(&in_buf, frame.FrameType.headers, 100);
    try std.testing.expectError(error.Incomplete, conn.processRequest(in_buf[0..n], &out_buf, okHandler));
}

test "Connection.processRequest: header block within max_request_header_block is accepted (#6)" {
    var probe: [512]u8 = undefined;
    var pw: FrameWriter = .{ .buf = &probe };
    try pw.addRequestHeaders("GET", "/");
    const block_len = pw.pos - (try frame.parseHeader(pw.bytes())).header_len;

    var conn: Connection(.{ .max_request_header_block = 64 }) = .{};
    try std.testing.expect(block_len <= 64);
    var out_buf: [512]u8 = undefined;
    _ = try conn.processRequest(pw.bytes(), &out_buf, okHandler);

    var tight: Connection(.{ .max_request_header_block = 8 }) = .{};
    try std.testing.expect(block_len > 8);
    try std.testing.expectError(error.HeaderBlockTooLarge, tight.processRequest(pw.bytes(), &out_buf, okHandler));
}

// ---- Field section size (#5) ------------------------------------------------

fn countingOkHandler(_: *const Request, res: *Response) void {
    FieldSectionHandler.calls += 1;
    res.status = 200;
}
const FieldSectionHandler = struct {
    var calls: usize = 0;
};

fn requestFields() [4]QpackField {
    return .{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "host" },
    };
}

test "request validation #12: requires scheme before dispatch" {
    const fields = requestFields();
    try expectRequestFields(&(fields[0..2].* ++ fields[3..4].*), null, false);
    try expectRequestFields(&fields, null, true);
}

fn expectRequestFields(headers: []const QpackField, trailers: ?[]const QpackField, valid: bool) !void {
    var conn: DefaultConn = .{};
    var in_buf: [512]u8 = undefined;
    var out_buf: [256]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addFields(headers);
    if (trailers) |fields| try w.addFields(fields);
    FieldSectionHandler.calls = 0;
    const result = conn.processRequest(w.bytes(), &out_buf, countingOkHandler);
    if (valid) {
        _ = try result;
        return std.testing.expectEqual(@as(usize, 1), FieldSectionHandler.calls);
    }
    try std.testing.expectEqual(@as(usize, 0), FieldSectionHandler.calls);
    try expectRequestError(error.InvalidFrame, .message_error, result);
}

fn expectRequestError(expected: Error, code: H3Error, result: Error!usize) !void {
    try std.testing.expectError(expected, result);
    if (result) |_| unreachable else |err| {
        try std.testing.expectEqual(code, requestErrorCode(err));
    }
}

test "request validation #12: requires method and nonempty path" {
    const fields = requestFields();
    try expectRequestFields(fields[1..], null, false);
    try expectRequestFields(&(fields[0..1].* ++ fields[2..].*), null, false);
    var empty_path = fields;
    empty_path[1].value = "";
    try expectRequestFields(&empty_path, null, false);
    try expectRequestFields(&fields, null, true);
}

test "request validation #12: pseudo-header values" {
    const Case = struct { index: usize, value: []const u8, valid: bool };
    for ([_]Case{
        .{ .index = 0, .value = "", .valid = false },
        .{ .index = 0, .value = "GET /x", .valid = false },
        .{ .index = 0, .value = "M-SEARCH", .valid = true },
        .{ .index = 1, .value = "x", .valid = false },
        .{ .index = 1, .value = "?q", .valid = false },
        .{ .index = 1, .value = "*", .valid = false },
        .{ .index = 1, .value = "/a|b?x=@", .valid = true },
        .{ .index = 2, .value = "", .valid = false },
        .{ .index = 2, .value = "https:", .valid = false },
        .{ .index = 2, .value = "1http", .valid = false },
        .{ .index = 2, .value = "HTTPS", .valid = true },
        .{ .index = 2, .value = "coap+tcp", .valid = true },
        .{ .index = 3, .value = "user@host", .valid = false },
        .{ .index = 3, .value = "host/x", .valid = false },
        .{ .index = 3, .value = "[::1]:443", .valid = true },
    }) |case| {
        var fields = requestFields();
        fields[case.index].value = case.value;
        try expectRequestFields(&fields, null, case.valid);
    }
    var options = requestFields();
    options[0].value = "OPTIONS";
    options[1].value = "*";
    try expectRequestFields(&options, null, true);
    var upper = requestFields();
    upper[2].value = "HTTPS";
    try expectRequestFields(upper[0..3], null, false);
}

test "request validation #12: path characters for HTTP and other schemes" {
    for ([_][]const u8{ "https", "urn" }) |scheme| {
        var fields = requestFields();
        fields[2].value = scheme;
        for ([_][]const u8{ "/a b", "/a\tb", "/a#b", "" }) |path| {
            fields[1].value = path;
            try expectRequestFields(&fields, null, false);
        }
        fields[1].value = "/a|\"é\"?x=@";
        try expectRequestFields(&fields, null, true);
    }
}

test "request validation #12: path and authority syntax for other schemes" {
    var fields = requestFields();
    fields[2].value = "foo";
    for ([_][]const u8{ "@other/", "admin", "?q", "*" }) |path| {
        fields[1].value = path;
        try expectRequestFields(&fields, null, false);
    }
    fields[0].value = "OPTIONS";
    try expectRequestFields(&fields, null, true);

    fields[0].value = "GET";
    fields[1].value = "/admin?q";
    try expectRequestFields(&fields, null, true);
    try expectRequestFields(fields[0..3], null, true);
    fields[2].value = "coap+tcp";
    try expectRequestFields(&fields, null, true);
    for ([_][]const u8{ "a b", "a\tb", "a/b", "a?b", "a#b", "a\\b" }) |authority| {
        fields[3].value = authority;
        try expectRequestFields(&fields, null, false);
    }
    fields[3].value = "user@host";
    try expectRequestFields(&fields, null, true);
}

test "request validation #12: invalid CONNECT authority values" {
    var fields = [_]QpackField{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "[::1]:443" },
    };
    try expectRequestFields(&fields, null, true);
    for ([_][]const u8{ "a b:443", "a\tb:443", "a/b:443", "a?b:443", "a#b:443", "a\\b:443", "user@host:443", ":443", ":" }) |authority| {
        fields[1].value = authority;
        try expectRequestFields(&fields, null, false);
    }
}

test "request validation #12: Host fallback uses HTTP authority value rules" {
    for ([_][]const u8{ "http", "https" }) |scheme| {
        var fields = requestFields();
        fields[2].value = scheme;
        for ([_][]const u8{ "a b", "a\tb", "a/b", "a?b", "a#b", "user@host", "a\\b", "", ":443", ":" }) |value| {
            fields[3] = .{ .name = ":authority", .value = value };
            try expectRequestFields(&fields, null, false);
            fields[3].name = "host";
            try expectRequestFields(&fields, null, false);
        }
        fields[3].value = "[::1]:443";
        try expectRequestFields(&fields, null, true);
    }
}

test "request validation #24: http and https parse the authority as host and port" {
    const valid = [_][]const u8{ "host", "host:443", "host:", "host:0", "host:00443", "host:65535", "[::1]", "[::1]:443", "[::1]:", "[v1.a:b]:443" };
    const invalid = [_][]const u8{ "host:abc", "host:65536", "host:-1", "host:443:443", "::1", "2001:db8::1", "[::1", "::1]", "[]", "[::1%25en0]", "[::1]443", "[::1]:abc" };
    for ([_][]const u8{ "http", "https", "HTTPS" }) |scheme| {
        var fields = requestFields();
        fields[2].value = scheme;
        // The authority can come from :authority or from Host.
        for ([_][]const u8{ ":authority", "host" }) |name| {
            fields[3].name = name;
            for (valid) |value| {
                fields[3].value = value;
                try expectRequestFields(&fields, null, true);
            }
            for (invalid) |value| {
                fields[3].value = value;
                try expectRequestFields(&fields, null, false);
            }
        }
    }
}

test "request validation #24: other schemes do not parse the authority" {
    var fields = requestFields();
    fields[2].value = "foo";
    for ([_][]const u8{ "", ":443", "host:abc", "host:65536", "::1", "[::1", "[::1]443" }) |value| {
        fields[3].value = value;
        try expectRequestFields(&fields, null, true);
    }
}

test "request validation #24: CONNECT needs a host and a port" {
    var fields = [_]QpackField{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "" },
    };
    for ([_][]const u8{ "host:443", "host:1", "host:00443", "192.0.2.1:65535", "[::1]:443", "[v1.a:b]:443" }) |value| {
        fields[1].value = value;
        try expectRequestFields(&fields, null, true);
    }
    for ([_][]const u8{ "host", "host:", "host:0", "host:000", "[::1]:0", "host:abc", "host:65536", "[::1]", "[::1]:", "[::1", "[::1:443", "[::1]443", "::1:443" }) |value| {
        fields[1].value = value;
        try expectRequestFields(&fields, null, false);
    }
    // Host does not supply a missing port.
    fields[1].value = "host";
    try expectRequestFields(&(fields ++ [1]QpackField{.{ .name = "host", .value = "host:443" }}), null, false);
}

test "request validation #24: a CONNECT Host can omit the port" {
    // The example in RFC 9110 §9.3.6.
    try expectRequestFields(&.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "server.example.com:80" },
        .{ .name = "host", .value = "server.example.com" },
    }, null, true);
}

test "request validation #12: rejects repeated, unknown, response and late pseudo-headers" {
    const fields = requestFields();
    for (fields) |field| {
        try expectRequestFields(&(fields ++ [1]QpackField{field}), null, false);
    }
    for ([_][]const u8{ ":unknown", ":status", ":protocol" }) |name| {
        try expectRequestFields(&(fields ++ [1]QpackField{.{ .name = name, .value = "value" }}), null, false);
    }
    const regular = [_]QpackField{.{ .name = "x-test", .value = "value" }};
    try expectRequestFields(&(fields[0..3].* ++ regular ++ fields[3..].*), null, false);
    try expectRequestFields(&(fields ++ regular), null, true);
}

test "request validation #12: CONNECT requires authority and omits scheme and path" {
    const fields = [_]QpackField{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "host:443" },
    };
    try expectRequestFields(fields[0..1], null, false);
    try expectRequestFields(&(fields[0..1].* ++ [1]QpackField{.{ .name = ":authority", .value = "" }}), null, false);
    for ([_]QpackField{
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    }) |field| {
        try expectRequestFields(&(fields ++ [1]QpackField{field}), null, false);
    }
    try expectRequestFields(&fields, null, true);
}

test "request validation #12: http and https require matching nonempty authority or Host" {
    for ([_][]const u8{ "http", "https" }) |scheme| {
        var fields = requestFields();
        fields[2].value = scheme;
        const host = [_]QpackField{.{ .name = "host", .value = "host" }};
        const other_host = [_]QpackField{.{ .name = "host", .value = "other" }};
        const empty_host = [_]QpackField{.{ .name = "host", .value = "" }};
        try expectRequestFields(fields[0..3], null, false);
        try expectRequestFields(&(fields ++ other_host), null, false);
        try expectRequestFields(&(fields ++ empty_host), null, false);
        try expectRequestFields(&(fields[0..3].* ++ empty_host), null, false);
        try expectRequestFields(&(fields[0..3].* ++ host), null, true);
        try expectRequestFields(&(fields ++ host), null, true);
        try expectRequestFields(&fields, null, true);
        fields[3].value = "";
        try expectRequestFields(&(fields ++ host), null, false);
        try expectRequestFields(&fields, null, false);
    }
    var other_scheme = requestFields();
    other_scheme[2].value = "urn";
    try expectRequestFields(other_scheme[0..3], null, true);
}

test "request validation #12: field names and values in headers and trailers" {
    const fields = requestFields();
    for ([_]QpackField{
        .{ .name = "X-Test", .value = "value" },
        .{ .name = "x test", .value = "value" },
        .{ .name = "", .value = "value" },
        .{ .name = "x-test", .value = " value" },
        .{ .name = "x-test", .value = "value " },
        .{ .name = "x-test", .value = "\tvalue" },
        .{ .name = "x-test", .value = "value\t" },
    }) |field| {
        try expectRequestFields(&(fields ++ [1]QpackField{field}), null, false);
        try expectRequestFields(&fields, &.{field}, false);
    }
    for (0..128) |byte| {
        const c: u8 = @intCast(byte);
        if (c == '\t' or (c >= 0x20 and c != 0x7f)) continue;
        const value = [_]u8{ 'a', c, 'b' };
        const field: QpackField = .{ .name = "x-test", .value = &value };
        try expectRequestFields(&(fields ++ [1]QpackField{field}), null, false);
        try expectRequestFields(&fields, &.{field}, false);
    }
    var bad_pseudo = fields;
    bad_pseudo[1].value = "/bad\nvalue";
    try expectRequestFields(&bad_pseudo, null, false);
    const valid = [_]QpackField{ .{ .name = "x_test~", .value = "a \tb\x80" }, .{ .name = "x-empty", .value = "" } };
    try expectRequestFields(&(fields ++ valid), &valid, true);
}

test "request validation #12: connection fields and TE in headers and trailers" {
    const fields = requestFields();
    for ([_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te" }) |name| {
        const field: QpackField = .{ .name = name, .value = "gzip" };
        try expectRequestFields(&(fields ++ [1]QpackField{field}), null, false);
        try expectRequestFields(&fields, &.{field}, false);
    }
    const te = [_]QpackField{.{ .name = "te", .value = "trailers" }};
    try expectRequestFields(&(fields ++ te), null, true);
    try expectRequestFields(&fields, &te, false);
    try expectRequestFields(&(fields ++ [1]QpackField{.{ .name = "te", .value = "trailers, gzip" }}), null, false);
}

test "request validation #12: handler sees scheme and authority" {
    const Capture = struct {
        var scheme: ?[]const u8 = null;
        var authority: ?[]const u8 = null;
        fn handle(req: *const Request, _: *Response) void {
            scheme = req.scheme;
            authority = req.authority;
        }
    };
    const fields = requestFields();
    var conn: DefaultConn = .{};
    var in_buf: [256]u8 = undefined;
    var out_buf: [256]u8 = undefined;
    var w: FrameWriter = .{ .buf = &in_buf };
    try w.addFields(&fields);
    _ = try conn.processRequest(w.bytes(), &out_buf, Capture.handle);
    try std.testing.expectEqualStrings("https", Capture.scheme.?);
    try std.testing.expectEqualStrings("host", Capture.authority.?);

    w.pos = 0;
    try w.addFields(&(fields[0..3].* ++ [1]QpackField{.{ .name = "host", .value = "fallback" }}));
    _ = try conn.processRequest(w.bytes(), &out_buf, Capture.handle);
    try std.testing.expectEqualStrings("https", Capture.scheme.?);
    try std.testing.expectEqualStrings("fallback", Capture.authority.?);

    w.pos = 0;
    try w.addFields(&.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "host:443" } });
    _ = try conn.processRequest(w.bytes(), &out_buf, Capture.handle);
    try std.testing.expectEqual(@as(?[]const u8, null), Capture.scheme);
    try std.testing.expectEqualStrings("host:443", Capture.authority.?);
}

test "request validation #12: field limits precede malformed fields" {
    const fields = requestFields();
    const malformed = [_]QpackField{.{ .name = "connection", .value = "close" }};
    var in_buf: [2048]u8 = undefined;
    var out_buf: [256]u8 = undefined;
    var conn: Connection(.{ .max_header_fields = max_header_fields_limit }) = .{};
    var w: FrameWriter = .{ .buf = &in_buf };
    conn.init(.{ .max_field_section_size = fieldSectionSize(&fields) });
    try w.addFields(&(fields ++ malformed));
    FieldSectionHandler.calls = 0;
    try expectRequestError(error.HeaderSectionTooLarge, .excessive_load, conn.processRequest(w.bytes(), &out_buf, countingOkHandler));

    w.pos = 0;
    try w.addFields(&fields);
    const large_trailers = malformed ++ [3]QpackField{
        .{ .name = "x-checksum", .value = "abc123" },
        .{ .name = "x-request-id", .value = "123456" },
        .{ .name = "x-test", .value = "value" },
    };
    try w.addFields(&large_trailers);
    try expectRequestError(error.HeaderSectionTooLarge, .excessive_load, conn.processRequest(w.bytes(), &out_buf, countingOkHandler));

    w.pos = 0;
    conn.init(.{});
    var too_many: [server_types.MAX_HEADERS]QpackField = undefined;
    @memset(&too_many, .{ .name = "age", .value = "0" });
    try w.addFields(&(fields ++ malformed ++ too_many));
    try w.addFields(&malformed);
    try expectRequestError(error.TooManyHeaders, .excessive_load, conn.processRequest(w.bytes(), &out_buf, countingOkHandler));
    // 68 fields decode, so the regular field limit is what rejects these.
    for ([_]bool{ false, true }) |with_trailers| {
        w.pos = 0;
        try w.addFields(&(fields[0..3].* ++ malformed ++ too_many));
        if (with_trailers) try w.addFields(&malformed);
        try expectRequestError(error.TooManyHeaders, .excessive_load, conn.processRequest(w.bytes(), &out_buf, countingOkHandler));
    }
    try std.testing.expectEqual(@as(usize, 0), FieldSectionHandler.calls);
}

test "fieldSectionSize: name + value + 32 per field (RFC 9114 §4.2.2)" {
    const f = requestFields();
    // 7+3, 5+1, 7+5, 10+4 = 42, plus 4 * 32.
    try std.testing.expectEqual(@as(u64, 42 + 128), fieldSectionSize(&f));
}

test "Connection.processRequest: header section at max_field_section_size is accepted (#5)" {
    var conn: DefaultConn = .{};
    const f = requestFields();
    conn.init(.{ .max_field_section_size = fieldSectionSize(&f) });
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    FieldSectionHandler.calls = 0;
    _ = try conn.processRequest(in_buf[0..in_len], &out_buf, countingOkHandler);
    try std.testing.expectEqual(@as(usize, 1), FieldSectionHandler.calls);
}

test "Connection.processRequest: header section one byte over max_field_section_size is rejected (#5)" {
    var conn: DefaultConn = .{};
    const f = requestFields();
    conn.init(.{ .max_field_section_size = fieldSectionSize(&f) - 1 });
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    FieldSectionHandler.calls = 0;
    try std.testing.expectError(
        error.HeaderSectionTooLarge,
        conn.processRequest(in_buf[0..in_len], &out_buf, countingOkHandler),
    );
    try std.testing.expectEqual(@as(usize, 0), FieldSectionHandler.calls);
}

test "Connection.processRequest: response within / over peer max_field_section_size (#5)" {
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    // Response section is just ":status: 200" = 7 + 3 + 32 = 42.
    var ok: DefaultConn = .{};
    ok.peer_settings.max_field_section_size = 42;
    _ = try ok.processRequest(in_buf[0..in_len], &out_buf, countingOkHandler);

    var tight: DefaultConn = .{};
    tight.peer_settings.max_field_section_size = 41;
    try std.testing.expectError(
        error.PeerFieldSectionTooLarge,
        tight.processRequest(in_buf[0..in_len], &out_buf, countingOkHandler),
    );
}

test "Connection.buildPushPromise: respects peer max_field_section_size (#5)" {
    var conn: DefaultConn = .{};
    const p = try testPromise("/a");
    // :method GET (7+3+32) + :path /a (5+2+32) + :scheme https (7+5+32)
    // + :authority host (10+4+32) = 171.
    var buf: [256]u8 = undefined;
    conn.peer_settings.max_field_section_size = 171;
    _ = try conn.buildPushPromise(0, &p, &buf);
    conn.peer_settings.max_field_section_size = 170;
    try std.testing.expectError(error.PeerFieldSectionTooLarge, conn.buildPushPromise(0, &p, &buf));
}

// ---- Response and push promise validation (#13) ----------------------------

const ResponseCase = struct {
    var status: u16 = 200;
    var field: ?server_types.HeaderField = null;

    fn handler(_: *const Request, res: *Response) void {
        res.status = status;
        if (field) |f| res.headers.add(f.name, f.value) catch unreachable;
        _ = addTestPush(res, "GET", "/style.css");
    }
};

fn expectResponse(status: u16, field: ?server_types.HeaderField, valid: bool) !void {
    ResponseCase.status = status;
    ResponseCase.field = field;
    var conn = try pushEnabledConn();
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    const result = conn.processRequest(in_buf[0..in_len], &out_buf, ResponseCase.handler);
    if (valid) {
        _ = try result;
        return std.testing.expectEqual(@as(u64, 1), conn.next_push_id);
    }
    try expectRequestError(error.InvalidResponse, .internal_error, result);
    // No push ID was used, and the connection still serves requests.
    try std.testing.expectEqual(@as(u64, 0), conn.next_push_id);
    _ = try conn.processRequest(in_buf[0..in_len], &out_buf, pushHandler);
    try std.testing.expectEqual(@as(u64, 1), conn.next_push_id);
}

test "response validation #13: status must be a final status" {
    for ([_]u16{ 0, 99, 100, 101, 103, 199, 600, 999, 1000, 65535 }) |status|
        try expectResponse(status, null, false);
    for ([_]u16{ 200, 204, 304, 599 }) |status| try expectResponse(status, null, true);
}

test "response validation #13: field names and values" {
    for ([_]server_types.HeaderField{
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "", .value = "v" },
        .{ .name = "x test", .value = "v" },
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-test", .value = " v" },
        .{ .name = "x-test", .value = "v\t" },
        .{ .name = "x-test", .value = "a\r\nb" },
        .{ .name = "x-test", .value = "a\x00b" },
        .{ .name = "x-test", .value = "a\x7fb" },
    }) |field| try expectResponse(200, field, false);
    try expectResponse(200, .{ .name = "x-test", .value = "a \tb\x80" }, true);
    try expectResponse(200, .{ .name = "x-empty", .value = "" }, true);
}

test "response validation #13: connection-specific fields" {
    for ([_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te" }) |name|
        try expectResponse(200, .{ .name = name, .value = "trailers" }, false);
}

/// Build a promise carrying exactly `fields` and check whether it is accepted.
fn expectPushFields(method: []const u8, path: []const u8, fields: []const server_types.HeaderField, valid: bool) !void {
    var conn = try pushEnabledConn();
    var p: PushPromise = .{ .method = method, .path = path, .headers = .{} };
    for (fields) |f| try p.headers.add(f.name, f.value);
    var buf: [512]u8 = undefined;
    const result = conn.buildPushPromise(0, &p, &buf);
    if (valid) {
        _ = try result;
    } else {
        try std.testing.expectError(error.InvalidPushPromise, result);
    }
}

const push_scheme: server_types.HeaderField = .{ .name = ":scheme", .value = "https" };
const push_authority: server_types.HeaderField = .{ .name = ":authority", .value = "host" };

/// The same with `:scheme` and `:authority` ahead of `regular`.
fn expectPush(method: []const u8, path: []const u8, regular: []const server_types.HeaderField, valid: bool) !void {
    var fields: [8]server_types.HeaderField = undefined;
    fields[0] = push_scheme;
    fields[1] = push_authority;
    @memcpy(fields[2..][0..regular.len], regular);
    try expectPushFields(method, path, fields[0 .. 2 + regular.len], valid);
}

test "push promise validation #13: method and path" {
    for ([_][2][]const u8{
        .{ "", "/" },
        .{ "GE T", "/" },
        .{ "CONNECT", "/" },
        .{ "POST", "/" },
        .{ "PUT", "/" },
        .{ "DELETE", "/" },
        .{ "OPTIONS", "/" },
        .{ "OPTIONS", "*" },
        .{ "get", "/" },
        .{ "GET", "" },
        .{ "GET", "a" },
        .{ "GET", "*" },
        .{ "GET", "/a b" },
        .{ "GET", "/a\tb" },
        .{ "GET", "/a#b" },
        .{ "GET", "/a\r\nb" },
    }) |case| try expectPush(case[0], case[1], &.{}, false);
    try expectPush("GET", "/", &.{}, true);
    try expectPush("HEAD", "/a?b=1", &.{}, true);
}

test "push promise validation #13: regular fields" {
    for ([_]server_types.HeaderField{
        .{ .name = "Accept", .value = "*/*" },
        .{ .name = "x test", .value = "v" },
        .{ .name = "x-test", .value = "v " },
        .{ .name = "x-test", .value = "a\nb" },
        .{ .name = "connection", .value = "close" },
        .{ .name = "keep-alive", .value = "1" },
        .{ .name = "proxy-connection", .value = "close" },
        .{ .name = "transfer-encoding", .value = "chunked" },
        .{ .name = "upgrade", .value = "h2c" },
        .{ .name = "te", .value = "gzip" },
    }) |field| try expectPush("GET", "/", &.{field}, false);
    try expectPush("GET", "/", &.{ .{ .name = "te", .value = "trailers" }, .{ .name = "accept", .value = "*/*" } }, true);
}

test "push promise validation #13: :scheme and :authority" {
    const scheme = push_scheme;
    const authority = push_authority;
    const host: server_types.HeaderField = .{ .name = "host", .value = "host" };
    const other: server_types.HeaderField = .{ .name = "host", .value = "other" };
    try expectPushFields("GET", "/", &.{ scheme, authority }, true);
    try expectPushFields("GET", "/", &.{ authority, scheme, host }, true);
    for ([_][]const server_types.HeaderField{
        &.{.{ .name = ":method", .value = "GET" }},
        &.{.{ .name = ":path", .value = "/" }},
        &.{.{ .name = ":status", .value = "200" }},
        &.{ scheme, scheme, authority },
        &.{ scheme, authority, authority },
        &.{ host, scheme, authority },
        &.{ scheme, host, authority },
        &.{ .{ .name = ":scheme", .value = "1http" }, authority },
        &.{ scheme, authority, other },
        &.{ scheme, authority, host, other },
    }) |fields| try expectPushFields("GET", "/", fields, false);
}

test "push promise validation #54: :scheme and :authority are required" {
    const host: server_types.HeaderField = .{ .name = "host", .value = "host" };
    for ([_][]const server_types.HeaderField{
        &.{},
        &.{push_scheme},
        &.{push_authority},
        &.{ push_scheme, host },
        &.{ push_scheme, .{ .name = "host", .value = "" } },
        &.{ push_scheme, .{ .name = "host", .value = "user@host" } },
        &.{ push_scheme, host, .{ .name = "host", .value = "other" } },
        &.{ .{ .name = ":scheme", .value = "urn" }, host },
    }) |fields| try expectPushFields("GET", "/", fields, false);
}

test "push promise validation #54: userinfo only outside http and https" {
    for ([_][]const u8{ "http", "https", "HTTPS", "foo" }) |name| {
        const scheme: server_types.HeaderField = .{ .name = ":scheme", .value = name };
        const http = !std.mem.eql(u8, name, "foo");
        for ([_][]const u8{ "user@host", ":443" }) |value|
            try expectPushFields("GET", "/", &.{ scheme, .{ .name = ":authority", .value = value } }, !http);
        for ([_][]const u8{ "", "a b", "a\tb", "a/b", "a?b", "a#b", "a\\b", "a\r\nb", "a\rb", "a\nb" }) |value|
            try expectPushFields("GET", "/", &.{ scheme, .{ .name = ":authority", .value = value } }, false);
    }
}

test "push promise validation #24: http and https parse :authority as host and port" {
    for ([_][]const u8{ "https", "foo" }) |name| {
        const scheme: server_types.HeaderField = .{ .name = ":scheme", .value = name };
        for ([_][]const u8{ "host:443", "host:", "[::1]:443" }) |value|
            try expectPushFields("GET", "/", &.{ scheme, .{ .name = ":authority", .value = value } }, true);
        for ([_][]const u8{ "host:abc", "host:65536", "[::1", "[::1]443", "::1" }) |value|
            try expectPushFields("GET", "/", &.{ scheme, .{ .name = ":authority", .value = value } }, std.mem.eql(u8, name, "foo"));
    }
}

test "push promise validation #54: content-length must be a single 0" {
    const zero: server_types.HeaderField = .{ .name = "content-length", .value = "0" };
    try expectPush("GET", "/", &.{zero}, true);
    for ([_][]const u8{ "1", "", "-0", "+0", "x", "0, 0", "18446744073709551616" }) |value|
        try expectPush("GET", "/", &.{.{ .name = "content-length", .value = value }}, false);
    try expectPush("GET", "/", &.{ zero, zero }, false);
}

fn invalidThenValidPushHandler(_: *const Request, res: *Response) void {
    const bad = addTestPush(res, "GET", "/a");
    bad.headers.add("Accept", "*/*") catch unreachable;
    _ = addTestPush(res, "GET", "/b");
}

test "push promise validation #13: processRequest leaves out an invalid push" {
    var conn = try pushEnabledConn();
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [512]u8 = undefined;
    const out_len = try conn.processRequest(in_buf[0..in_len], &out_buf, invalidThenValidPushHandler);

    const hdr = try frame.parseHeader(out_buf[0..out_len]);
    const end = hdr.header_len + @as(usize, @intCast(hdr.payload_len));
    const promise = try push_mod.parsePushPromise(out_buf[hdr.header_len..end]);
    try std.testing.expectEqual(@as(u64, 0), promise.push_id);
    var fields: [8]QpackField = undefined;
    var strings: [128]u8 = undefined;
    const count = try qpack_dec.decode(promise.header_block, &fields, &strings, null);
    try std.testing.expectEqual(@as(usize, 4), count);
    try std.testing.expectEqualStrings("/b", fields[1].value);
    try std.testing.expectEqual(frame.FrameType.headers, (try frame.parseHeader(out_buf[end..out_len])).frame_type);
    try std.testing.expectEqual(@as(u64, 1), conn.next_push_id);
}

// ---- Response content (#54) -------------------------------------------------

const ContentCase = struct {
    var status: u16 = 200;
    var lengths: []const []const u8 = &.{};
    var body: []const u8 = "";

    fn handler(_: *const Request, res: *Response) void {
        res.status = status;
        res.body = body;
        for (lengths) |v| res.headers.add("content-length", v) catch unreachable;
        _ = addTestPush(res, "GET", "/style.css");
    }
};

/// Answer a `method` request and check whether the response is sent. A refused
/// one must leave out_buf and the push ID untouched.
fn expectContent(method: []const u8, status: u16, lengths: []const []const u8, body: []const u8, valid: bool) !void {
    ContentCase.status = status;
    ContentCase.lengths = lengths;
    ContentCase.body = body;
    var conn = try pushEnabledConn();
    var in_buf: [256]u8 = undefined;
    const in_len = if (std.mem.eql(u8, method, "CONNECT")) blk: {
        var block: [64]u8 = undefined;
        const n = try qpack_enc.encode(&.{
            .{ .name = ":method", .value = method },
            .{ .name = ":authority", .value = "host:443" },
        }, &block, null);
        const h = try frame.writeHeader(&in_buf, frame.FrameType.headers, n);
        @memcpy(in_buf[h..][0..n], block[0..n]);
        break :blk h + n;
    } else try buildRequestStream(method, "/", "", &in_buf);
    var out_buf: [512]u8 = @splat(0xaa);
    const result = conn.processRequest(in_buf[0..in_len], &out_buf, ContentCase.handler);
    if (valid) {
        _ = try result;
    } else {
        try expectRequestError(error.InvalidResponse, .internal_error, result);
        try std.testing.expectEqualSlices(u8, &@as([512]u8, @splat(0xaa)), &out_buf);
        try std.testing.expectEqual(@as(u64, 0), conn.next_push_id);
    }
}

test "response validation #54: content-length syntax and body length" {
    try expectContent("GET", 200, &.{}, "abc", true);
    try expectContent("GET", 200, &.{"3"}, "abc", true);
    try expectContent("GET", 200, &.{"0"}, "", true);
    for ([_][]const u8{ "", "-1", "+3", "3 3", "3, 3", "x", "18446744073709551616" }) |value| {
        try expectContent("GET", 200, &.{value}, "abc", false);
        try expectContent("HEAD", 200, &.{value}, "", false);
        try expectContent("GET", 304, &.{value}, "", false);
    }
    try expectContent("GET", 200, &.{ "3", "3" }, "abc", false);
    try expectContent("HEAD", 200, &.{ "3", "4" }, "", false);
    try expectContent("GET", 200, &.{"2"}, "abc", false);
    try expectContent("GET", 404, &.{"4"}, "abc", false);
    try expectContent("GET", 200, &.{"3"}, "", false);
}

test "response validation #54: HEAD, 204, 205 and 304 have no body" {
    try expectContent("HEAD", 200, &.{}, "", true);
    try expectContent("HEAD", 200, &.{"10"}, "", true);
    try expectContent("HEAD", 200, &.{}, "abc", false);
    try expectContent("HEAD", 404, &.{"3"}, "abc", false);
    // A GET would get no content with a 205.
    try expectContent("HEAD", 205, &.{}, "", true);
    try expectContent("HEAD", 205, &.{"0"}, "", true);
    try expectContent("HEAD", 205, &.{"5"}, "", false);
    try expectContent("HEAD", 205, &.{}, "abc", false);

    try expectContent("GET", 204, &.{}, "", true);
    try expectContent("GET", 204, &.{}, "abc", false);
    try expectContent("GET", 204, &.{"0"}, "", false);
    try expectContent("HEAD", 204, &.{"0"}, "", false);

    try expectContent("GET", 205, &.{}, "", true);
    try expectContent("GET", 205, &.{"0"}, "", true);
    try expectContent("GET", 205, &.{}, "abc", false);
    try expectContent("GET", 205, &.{"3"}, "", false);

    try expectContent("GET", 304, &.{}, "", true);
    try expectContent("GET", 304, &.{"10"}, "", true);
    try expectContent("GET", 304, &.{}, "abc", false);
}

test "response validation #54: CONNECT" {
    // A 2xx reply starts a tunnel: DATA is allowed, content-length is not.
    try expectContent("CONNECT", 200, &.{}, "tunnel", true);
    try expectContent("CONNECT", 204, &.{}, "tunnel", true);
    try expectContent("CONNECT", 200, &.{"6"}, "tunnel", false);
    try expectContent("CONNECT", 200, &.{"0"}, "", false);
    // Any other reply is an ordinary response.
    try expectContent("CONNECT", 403, &.{"2"}, "no", true);
    try expectContent("CONNECT", 403, &.{"3"}, "no", false);
}

test "response validation #54: nothing is written before a response is rejected" {
    // Status, field and content checks all run before the queued push.
    try expectContent("GET", 101, &.{}, "", false);
    try expectContent("GET", 200, &.{"x"}, "", false);
    try expectContent("GET", 204, &.{}, "abc", false);
}

test "Connection.processRequest: push_count past MAX_PUSH_PROMISES returns BufferTooSmall (#54)" {
    const S = struct {
        fn h(_: *const Request, res: *Response) void {
            for (0..server_types.MAX_PUSH_PROMISES) |_| _ = addTestPush(res, "GET", "/a");
            res.push_count = server_types.MAX_PUSH_PROMISES + 1;
        }
    };
    var conn = try pushEnabledConn();
    var in_buf: [256]u8 = undefined;
    const in_len = try buildRequestStream("GET", "/", "", &in_buf);
    var out_buf: [2048]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, conn.processRequest(in_buf[0..in_len], &out_buf, S.h));
    try std.testing.expectEqual(@as(u64, 0), conn.next_push_id);
}

test "controlAction: every control error closes the connection" {
    const cases = [_]struct { err: ControlError, code: H3Error }{
        .{ .err = error.MissingSettings, .code = .missing_settings },
        .{ .err = error.DuplicateSettings, .code = .frame_unexpected },
        .{ .err = error.UnexpectedFrame, .code = .frame_unexpected },
        .{ .err = error.InvalidFrame, .code = .frame_error },
        .{ .err = error.InvalidSettings, .code = .settings_error },
        .{ .err = error.InvalidId, .code = .id_error },
        .{ .err = error.SettingsTooLarge, .code = .excessive_load },
        .{ .err = error.PriorityUpdateTooLarge, .code = .excessive_load },
    };
    for (cases) |c| {
        try std.testing.expectEqual(Action{ .close_connection = c.code }, controlAction(c.err));
    }
}

test "requestAction: scope and code of each request error" {
    const close = [_]struct { err: Error, code: H3Error }{
        .{ .err = error.InvalidHeaders, .code = H3Error.qpack_decompression_failed },
        .{ .err = error.UnexpectedFrame, .code = .frame_unexpected },
        .{ .err = error.SkippedFramesTooLarge, .code = .excessive_load },
    };
    for (close) |c| {
        try std.testing.expectEqual(Action{ .close_connection = c.code }, requestAction(c.err, ""));
    }
    const reset = [_]struct { err: Error, code: H3Error }{
        .{ .err = error.InvalidFrame, .code = .message_error },
        .{ .err = error.HeaderBlockTooLarge, .code = .excessive_load },
        .{ .err = error.HeaderSectionTooLarge, .code = .excessive_load },
        .{ .err = error.TooManyHeaders, .code = .excessive_load },
        .{ .err = error.BodyTooLarge, .code = .excessive_load },
        .{ .err = error.PeerFieldSectionTooLarge, .code = .internal_error },
        .{ .err = error.InvalidResponse, .code = .internal_error },
        .{ .err = error.BufferTooSmall, .code = .internal_error },
        .{ .err = error.ShutdownError, .code = .internal_error },
        .{ .err = error.RequestRejected, .code = .request_rejected },
    };
    for (reset) |c| {
        try std.testing.expectEqual(Action{ .reset_stream = c.code }, requestAction(c.err, ""));
    }
}

test "requestAction: Incomplete depends on how the stream ends" {
    const missing_headers = Action{ .reset_stream = .request_incomplete };
    const cut_off = Action{ .close_connection = .frame_error };
    const cases = [_]struct { bytes: []const u8, action: Action }{
        // No frames, and one whole unknown frame with no HEADERS.
        .{ .bytes = "", .action = missing_headers },
        .{ .bytes = &.{ 0x21, 0x01, 0xaa }, .action = missing_headers },
        // A type with no length.
        .{ .bytes = &.{0x01}, .action = cut_off },
        // HEADERS declaring 4 bytes and carrying 1.
        .{ .bytes = &.{ 0x01, 0x04, 0x00 }, .action = cut_off },
        // A whole unknown frame, then a cut-off one.
        .{ .bytes = &.{ 0x21, 0x00, 0x21, 0x02, 0xaa }, .action = cut_off },
        // HEADERS, then DATA declaring 100 bytes and carrying none.
        .{ .bytes = &.{ 0x01, 0x00, 0x00, 0x40, 0x64 }, .action = cut_off },
    };
    var conn: Connection(.{}) = .{};
    var out: [64]u8 = undefined;
    for (cases) |c| {
        try std.testing.expectError(error.Incomplete, conn.processRequest(c.bytes, &out, countingOkHandler));
        try std.testing.expectEqual(c.action, requestAction(error.Incomplete, c.bytes));
    }
}

test "encoderStreamAction: errors close the connection, Incomplete waits" {
    const close = Action{ .close_connection = H3Error.qpack_encoder_stream_error };
    const errors = [_]qpack.encoder_stream.Error{
        error.Overflow,     error.InvalidCode,     error.EosInValue,    error.BufferTooSmall,
        error.InvalidIndex, error.InvalidCapacity, error.EntryTooLarge, error.StringTooLarge,
    };
    for (errors) |err| try std.testing.expectEqual(close, encoderStreamAction(err).?);
    try std.testing.expectEqual(Action{ .close_connection = .internal_error }, encoderStreamAction(error.OutOfSlots).?);
    try std.testing.expectEqual(@as(?Action, null), encoderStreamAction(error.Incomplete));
}

// -- peer unidirectional streams (RFC 9114 §6.2, RFC 9204 §4.2) ---------------

/// Stream type 0x00, an empty SETTINGS frame, then MAX_PUSH_ID 9.
const control_stream_bytes = [_]u8{ 0x00, 0x04, 0x00, 0x0d, 0x01, 0x09 };

/// `value` as a varint of `len` bytes, minimal or not.
fn wideVarint(buf: *[8]u8, value: u64, len: usize) []const u8 {
    std.mem.writeInt(u64, buf, value, .big);
    const out = buf[8 - len ..];
    out[0] |= @as(u8, std.math.log2_int(usize, len)) << 6;
    return out;
}

/// Deliver `bytes` in `chunk`-sized pieces, keeping what is not used up, as a
/// transport adapter does. Returns the number of bytes still held.
fn feedUniStream(conn: *DefaultConn, uni: *UniStream, bytes: []const u8, chunk: usize) UniStreamError!usize {
    var start: usize = 0;
    var end: usize = 0;
    while (end < bytes.len) {
        end = @min(end + chunk, bytes.len);
        start += try conn.processUniStream(uni, bytes[start..end]);
    }
    return bytes.len - start;
}

fn openPeerStream(conn: *DefaultConn, stream_type: u8) !UniStream {
    var uni: UniStream = .{};
    try std.testing.expectEqual(1, try conn.processUniStream(&uni, &.{stream_type}));
    return uni;
}

test "processUniStream: routes each stream type, in every varint length and split" {
    const cases = [_]struct { type: u64, kind: UniStream.Kind }{
        .{ .type = 0x00, .kind = .control },
        .{ .type = 0x02, .kind = .qpack_encoder },
        .{ .type = 0x03, .kind = .qpack_decoder },
        .{ .type = 0x21, .kind = .ignored },
    };
    for (cases) |c| {
        for ([_]usize{ 1, 2, 4, 8 }) |len| {
            var type_buf: [8]u8 = undefined;
            const bytes = wideVarint(&type_buf, c.type, len);
            for (0..len) |split| {
                var conn: DefaultConn = .{};
                var uni: UniStream = .{};
                try std.testing.expectEqual(0, try conn.processUniStream(&uni, bytes[0..split]));
                try std.testing.expectEqual(.pending, uni.kind);
                try std.testing.expectEqual(len, try conn.processUniStream(&uni, bytes));
                try std.testing.expectEqual(c.kind, uni.kind);
            }
        }
    }
}

test "processUniStream: handles control frames split at any boundary" {
    var type_buf: [8]u8 = undefined;
    for ([_]usize{ 1, 2, 4, 8 }) |len| {
        var bytes: [16]u8 = undefined;
        const type_bytes = wideVarint(&type_buf, 0, len);
        @memcpy(bytes[0..len], type_bytes);
        @memcpy(bytes[len..][0 .. control_stream_bytes.len - 1], control_stream_bytes[1..]);
        const all = bytes[0 .. len + control_stream_bytes.len - 1];

        for (1..all.len + 1) |chunk| {
            var conn: DefaultConn = .{};
            var uni: UniStream = .{};
            try std.testing.expectEqual(0, try feedUniStream(&conn, &uni, all, chunk));
            try std.testing.expect(conn.peer_settings_received);
            try std.testing.expectEqual(@as(?u64, 9), conn.max_push_id);
        }
    }
}

test "processUniStream: impossible GOAWAY length closes with H3_FRAME_ERROR" {
    var conn: DefaultConn = .{};
    var uni = try openPeerStream(&conn, 0x00);
    var wire: ControlWire = .{};
    try wire.settings(.{});
    const settings_len = wire.len;
    wire.len += try frame.writeHeader(wire.buf[wire.len..], frame.FrameType.goaway, max_single_varint_payload_len + 1);

    // The caller retains the partial header until its length arrives.
    try std.testing.expectEqual(settings_len, try conn.processUniStream(&uni, wire.bytes()[0 .. wire.len - 1]));
    try std.testing.expect(conn.peer_settings_received);
    try std.testing.expectError(error.InvalidFrame, conn.processUniStream(&uni, wire.bytes()[settings_len..]));
    try std.testing.expectEqual(Action{ .close_connection = .frame_error }, uniStreamAction(error.InvalidFrame));
    try std.testing.expectEqual(null, conn.peer_goaway_id);
    try std.testing.expectError(error.InvalidFrame, conn.uniStreamClosed(&uni));
}

test "processUniStream: SETTINGS above the local limit closes with H3_EXCESSIVE_LOAD" {
    var conn: DefaultConn = .{};
    var uni = try openPeerStream(&conn, 0x00);
    var header: [16]u8 = undefined;
    const len = try frame.writeHeader(&header, frame.FrameType.settings, max_settings_payload_len + 1);

    try std.testing.expectError(error.SettingsTooLarge, conn.processUniStream(&uni, header[0..len]));
    try std.testing.expectEqual(Action{ .close_connection = .excessive_load }, uniStreamAction(error.SettingsTooLarge));
    try std.testing.expect(!conn.peer_settings_received);
}

test "processUniStream: control stream errors are reported and sticky" {
    var conn: DefaultConn = .{};
    var uni: UniStream = .{};
    // MAX_PUSH_ID before SETTINGS.
    try std.testing.expectError(error.MissingSettings, conn.processUniStream(&uni, &.{ 0x00, 0x0d, 0x01, 0x09 }));
    try std.testing.expectEqual(
        Action{ .close_connection = .missing_settings },
        uniStreamAction(error.MissingSettings),
    );
    var other: UniStream = .{};
    try std.testing.expectError(error.MissingSettings, conn.processUniStream(&other, &.{0x02}));
    try std.testing.expectError(error.MissingSettings, conn.uniStreamClosed(&uni));
}

test "processUniStream: a second control, encoder or decoder stream is refused" {
    for ([_]u8{ 0x00, 0x02, 0x03 }) |stream_type| {
        var conn: DefaultConn = .{};
        var first = try openPeerStream(&conn, stream_type);
        var second: UniStream = .{};
        try std.testing.expectError(error.StreamCreation, conn.processUniStream(&second, &.{stream_type}));
        try std.testing.expectError(error.StreamCreation, conn.processUniStream(&first, ""));
        try std.testing.expectError(error.StreamCreation, conn.uniStreamClosed(&second));
    }
}

test "processUniStream: one of each critical stream is accepted" {
    var conn: DefaultConn = .{};
    for ([_]u8{ 0x03, 0x00, 0x02 }) |stream_type| _ = try openPeerStream(&conn, stream_type);
}

test "processUniStream: a push stream from the client is refused" {
    var type_buf: [8]u8 = undefined;
    for ([_]usize{ 1, 2, 4, 8 }) |len| {
        var conn: DefaultConn = .{};
        var uni: UniStream = .{};
        const bytes = wideVarint(&type_buf, 0x01, len);
        try std.testing.expectError(error.StreamCreation, conn.processUniStream(&uni, bytes));
    }
}

test "processUniStream: unknown and reserved types are discarded" {
    // Unassigned, two reserved values (0x1f * N + 0x21) and the largest type.
    for ([_]u64{ 0x04, 0x21, 0x1f * 1000 + 0x21, varint.MAX_VALUE }) |stream_type| {
        var conn: DefaultConn = .{};
        var type_buf: [8]u8 = undefined;
        const bytes = wideVarint(&type_buf, stream_type, 8);
        // Any number of them may be opened.
        for (0..3) |_| {
            var uni: UniStream = .{};
            try std.testing.expectEqual(8, try conn.processUniStream(&uni, bytes));
            try std.testing.expectEqual(.ignored, uni.kind);
            // Later bytes are data, even ones that look like a stream type.
            for ([_]u8{ 0x00, 0x01, 0x02 }) |b| {
                try std.testing.expectEqual(1, try conn.processUniStream(&uni, &.{b}));
            }
            try conn.uniStreamClosed(&uni);
        }
        _ = try openPeerStream(&conn, 0x00);
    }
}

test "processUniStream: QPACK instruction bytes are left to the caller" {
    for ([_]u8{ 0x02, 0x03 }) |stream_type| {
        var conn: DefaultConn = .{};
        var uni: UniStream = .{};
        try std.testing.expectEqual(1, try conn.processUniStream(&uni, &.{ stream_type, 0x20, 0x00 }));
        try std.testing.expectEqual(0, try conn.processUniStream(&uni, &.{ 0x20, 0x00 }));
    }
}

test "uniStreamClosed: closing a critical stream is an error" {
    for ([_]u8{ 0x00, 0x02, 0x03 }) |stream_type| {
        var conn: DefaultConn = .{};
        var uni = try openPeerStream(&conn, stream_type);
        try std.testing.expectError(error.ClosedCriticalStream, conn.uniStreamClosed(&uni));
        try std.testing.expectError(error.ClosedCriticalStream, conn.processUniStream(&uni, ""));
    }
}

test "uniStreamClosed: a stream may close before its type is complete" {
    var type_buf: [8]u8 = undefined;
    const bytes = wideVarint(&type_buf, 0, 8);
    var conn: DefaultConn = .{};
    for (0..bytes.len) |received| {
        var uni: UniStream = .{};
        try std.testing.expectEqual(0, try conn.processUniStream(&uni, bytes[0..received]));
        try conn.uniStreamClosed(&uni);
    }
    // None of them took the control stream's place.
    _ = try openPeerStream(&conn, 0x00);
}

test "uniStreamAction: codes" {
    try std.testing.expectEqual(
        Action{ .close_connection = .stream_creation_error },
        uniStreamAction(error.StreamCreation),
    );
    try std.testing.expectEqual(
        Action{ .close_connection = .closed_critical_stream },
        uniStreamAction(error.ClosedCriticalStream),
    );
    try std.testing.expectEqual(
        Action{ .close_connection = .frame_unexpected },
        uniStreamAction(error.UnexpectedFrame),
    );
}

// ---- Cookie field lines joined for the handler (#29) ----------------------

/// Copies the fields the handler saw, and keeps the address of the first
/// cookie value.
const CookieCapture = struct {
    var calls: usize = 0;
    var fields: [server_types.MAX_HEADERS]QpackField = undefined;
    var count: usize = 0;
    var strings: [32 * 1024]u8 = undefined;
    var cookie_ptr: ?[*]const u8 = null;

    fn h(req: *const Request, _: *Response) void {
        calls += 1;
        count = 0;
        cookie_ptr = if (req.headers.get("cookie")) |v| v.ptr else null;
        var pos: usize = 0;
        for (req.headers.items()) |f| {
            const name = strings[pos..][0..f.name.len];
            @memcpy(name, f.name);
            pos += name.len;
            const value = strings[pos..][0..f.value.len];
            @memcpy(value, f.value);
            pos += value.len;
            fields[count] = .{ .name = name, .value = value };
            count += 1;
        }
    }

    fn expect(expected: []const QpackField) !void {
        try std.testing.expectEqual(@as(usize, 1), calls);
        try std.testing.expectEqual(expected.len, count);
        for (expected, fields[0..count]) |e, a| {
            try std.testing.expectEqualStrings(e.name, a.name);
            try std.testing.expectEqualStrings(e.value, a.value);
        }
    }
};

/// Writes a request HEADERS frame whose field values are coded as asked.
const CookieRequest = struct {
    /// GET https / with a raw :authority, 11 bytes and four fields.
    const prefix = [_]u8{ 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 4, 'h', 'o', 's', 't' };

    block: [17 * 1024]u8 = prefix ++ @as([17 * 1024 - prefix.len]u8, @splat(0)),
    len: usize = prefix.len,
    stream: [17 * 1024 + 16]u8 = undefined,

    /// A field with a raw literal name.
    fn add(r: *CookieRequest, name: []const u8, value: []const u8) !void {
        const name_start = r.len;
        r.len += try qpack.int.encode(r.block[r.len..], 3, name.len);
        r.block[name_start] |= 0x20;
        @memcpy(r.block[r.len..][0..name.len], name);
        r.len += name.len;
        try r.addValue(value, false);
    }

    /// A cookie field named by static table entry 5.
    fn addCookie(r: *CookieRequest, value: []const u8, huffman: bool) !void {
        r.block[r.len] = 0x55;
        r.len += 1;
        try r.addValue(value, huffman);
    }

    fn addValue(r: *CookieRequest, value: []const u8, huffman: bool) !void {
        const len = if (huffman) qpack.huffman.encodedLen(value) else value.len;
        const value_start = r.len;
        r.len += try qpack.int.encode(r.block[r.len..], 7, len);
        if (huffman) r.block[value_start] |= 0x80;
        if (huffman) {
            _ = try qpack.huffman.encode(value, r.block[r.len..][0..len]);
        } else {
            @memcpy(r.block[r.len..][0..len], value);
        }
        r.len += len;
    }

    /// Add `count` raw cookies that bring the block to exactly `total` bytes.
    fn fill(r: *CookieRequest, count: usize, total: usize) !void {
        const value: [16 * 1024]u8 = @splat('r');
        for (0..count) |i| {
            const share = (total - r.len) / (count - i);
            // A representation byte and a length of one or more bytes.
            var value_len = share - 2;
            var len_buf: [8]u8 = @splat(0);
            while (1 + try qpack.int.encode(&len_buf, 7, value_len) + value_len > share) value_len -= 1;
            try r.addCookie(value[0..value_len], false);
        }
    }

    fn bytes(r: *CookieRequest) ![]const u8 {
        const n = try frame.writeHeader(&r.stream, frame.FrameType.headers, r.len);
        @memcpy(r.stream[n..][0..r.len], r.block[0..r.len]);
        return r.stream[0 .. n + r.len];
    }

    fn send(r: *CookieRequest, conn: anytype) !void {
        var out_buf: [256]u8 = undefined;
        CookieCapture.calls = 0;
        _ = try conn.processRequest(try r.bytes(), &out_buf, CookieCapture.h);
    }

    fn expectRefused(r: *CookieRequest, conn: anytype, err: Error, code: H3Error) !void {
        var out_buf: [256]u8 = undefined;
        CookieCapture.calls = 0;
        try expectRequestError(err, code, conn.processRequest(try r.bytes(), &out_buf, CookieCapture.h));
        try std.testing.expectEqual(@as(usize, 0), CookieCapture.calls);
    }
};

fn pointsInto(ptr: [*]const u8, buf: []const u8) bool {
    return @intFromPtr(ptr) >= @intFromPtr(buf.ptr) and @intFromPtr(ptr) < @intFromPtr(buf.ptr) + buf.len;
}

test "cookie #29: field lines are joined in order at the first one" {
    var conn: DefaultConn = .{};
    var two: CookieRequest = .{};
    try two.addCookie("a=1", false);
    try two.addCookie("b=2", false);
    try two.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "cookie", .value = "a=1; b=2" }});

    var three: CookieRequest = .{};
    try three.add("x-a", "1");
    try three.addCookie("a=1", false);
    try three.add("x-b", "2");
    try three.add("cookie", "b=2; c=3");
    try three.add("x-c", "3");
    try three.addCookie("d=4", false);
    try three.send(&conn);
    try CookieCapture.expect(&.{
        .{ .name = "x-a", .value = "1" },
        .{ .name = "cookie", .value = "a=1; b=2; c=3; d=4" },
        .{ .name = "x-b", .value = "2" },
        .{ .name = "x-c", .value = "3" },
    });
}

test "cookie #29: one field line is not copied and none adds no field" {
    var conn: DefaultConn = .{};
    var raw: CookieRequest = .{};
    try raw.addCookie("a=1; b=2", false);
    try raw.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "cookie", .value = "a=1; b=2" }});
    try std.testing.expect(pointsInto(CookieCapture.cookie_ptr.?, &raw.stream));

    var coded: CookieRequest = .{};
    try coded.addCookie("a=1; b=2", true);
    try coded.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "cookie", .value = "a=1; b=2" }});
    try std.testing.expect(pointsInto(CookieCapture.cookie_ptr.?, &conn.req_strings));

    var none: CookieRequest = .{};
    try none.add("x-a", "1");
    try none.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "x-a", .value = "1" }});
}

test "cookie #29: Huffman-coded and unencoded values are joined" {
    var conn: DefaultConn = .{};
    const values = [_][]const u8{ "session=abc", "theme=dark", "lang=en" };
    // Bit i says whether value i is Huffman-coded.
    for (0..8) |mask| {
        var r: CookieRequest = .{};
        for (values, 0..) |v, i| try r.addCookie(v, (mask >> @intCast(i)) & 1 == 1);
        // Decoded after the cookies, so it must not be overwritten by the join.
        try r.addCookie("last=1", true);
        r.block[r.len] = 0x50 | 4; // content-length by static name reference
        r.len += 1;
        try r.addValue("0", true);
        try r.send(&conn);
        try CookieCapture.expect(&.{
            .{ .name = "cookie", .value = "session=abc; theme=dark; lang=en; last=1" },
            .{ .name = "content-length", .value = "0" },
        });
    }
}

test "cookie #29: header block of the maximum size made of cookies" {
    const max_block = (Config{}).max_request_header_block;
    const max_strings = (Config{}).max_header_string_buf;
    const count = (Config{}).max_header_fields - 4;
    var conn: DefaultConn = .{};

    var full: CookieRequest = .{};
    try full.fill(count, max_block);
    try std.testing.expectEqual(max_block, full.len);
    try full.send(&conn);
    try std.testing.expectEqual(@as(usize, 1), CookieCapture.count);
    // Every byte of the block except the prefix and each line's name
    // reference and three-byte length, plus the separators.
    const joined = CookieCapture.fields[0].value;
    try std.testing.expectEqual(count - 1, std.mem.count(u8, joined, "; "));
    const values_len = std.mem.count(u8, joined, "r");
    try std.testing.expectEqual(values_len + 2 * (count - 1), joined.len);
    try std.testing.expectEqual(max_block - CookieRequest.prefix.len - 4 * count, values_len);

    var over: CookieRequest = .{};
    try over.fill(count, max_block + 1);
    try over.expectRefused(&conn, error.HeaderBlockTooLarge, .excessive_load);

    // Fill the Huffman scratch as well as the header block.
    const zeros: [max_strings + 1]u8 = @splat('0');
    for ([_]usize{ max_strings, max_strings + 1 }) |coded_len| {
        var mixed: CookieRequest = .{};
        try mixed.addCookie(zeros[0..coded_len], true);
        try mixed.fill(count - 1, max_block);
        if (coded_len > max_strings) {
            try mixed.expectRefused(&conn, error.TooManyHeaders, .excessive_load);
            continue;
        }
        try mixed.send(&conn);
        try std.testing.expectEqual(@as(usize, 1), CookieCapture.count);
        const value = CookieCapture.fields[0].value;
        try std.testing.expectEqualStrings(zeros[0..coded_len], value[0..coded_len]);
        try std.testing.expectEqual(
            coded_len + 2 * (count - 1) + std.mem.count(u8, value, "r"),
            value.len,
        );
    }
}

test "cookie #29: many empty cookie values" {
    const max_cookies = server_types.MAX_HEADERS;
    const separators: [max_cookies - 1][2]u8 = @splat("; ".*);
    var conn: Connection(.{ .max_header_fields = max_header_fields_limit }) = .{};
    var r: CookieRequest = .{};
    for (0..max_cookies) |_| try r.addCookie("", false);
    try r.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "cookie", .value = std.mem.asBytes(&separators) }});

    // One line too many is refused, although the joined field would fit.
    try r.addCookie("", false);
    try r.expectRefused(&conn, error.TooManyHeaders, .excessive_load);
}

test "cookie #29: the joined value has its own buffer in the Connection" {
    try std.testing.expectEqual(@as(usize, 16 * 1024 + 4 * 1024 + 128), @as(DefaultConn, undefined).req_cookie.len);
    const Small = Connection(.{ .max_request_header_block = 256, .max_header_string_buf = 32, .max_header_fields = 8 });
    try std.testing.expectEqual(@as(usize, 256 + 32 + 16), @as(Small, undefined).req_cookie.len);

    var conn: DefaultConn = .{};
    var r: CookieRequest = .{};
    try r.addCookie("a=1", false);
    try r.addCookie("b=2", true);
    try r.send(&conn);
    try std.testing.expect(pointsInto(CookieCapture.cookie_ptr.?, &conn.req_cookie));
}

test "cookie #29: limits count the field lines as received" {
    var conn: DefaultConn = .{};
    var r: CookieRequest = .{};
    try r.addCookie("a=1", false);
    try r.addCookie("b=2", false);
    // Each line counts its name, value and 32 bytes.
    const size = fieldSectionSize(&requestFields()) + 2 * (6 + 3 + 32);
    conn.init(.{ .max_field_section_size = size });
    try r.send(&conn);
    conn.init(.{ .max_field_section_size = size - 1 });
    try r.expectRefused(&conn, error.HeaderSectionTooLarge, .excessive_load);
}

test "cookie #29: an invalid character in any line is malformed" {
    var conn: DefaultConn = .{};
    for ([_][]const u8{ "b=\x00", "b=\n", "b=\x7f", " b=2", "b=2 " }) |bad| {
        for (0..3) |bad_index| {
            var r: CookieRequest = .{};
            for (0..3) |i| try r.addCookie(if (i == bad_index) bad else "a=1", false);
            try r.expectRefused(&conn, error.InvalidFrame, .message_error);
        }
    }
}

test "cookie #29: a later request does not see earlier cookies" {
    var conn: DefaultConn = .{};
    var first: CookieRequest = .{};
    try first.addCookie("secret=first", false);
    try first.addCookie("other=first", false);
    try first.send(&conn);

    var second: CookieRequest = .{};
    try second.addCookie("a=1", false);
    try second.addCookie("b=2", false);
    try second.send(&conn);
    try CookieCapture.expect(&.{.{ .name = "cookie", .value = "a=1; b=2" }});

    var none: CookieRequest = .{};
    try none.send(&conn);
    try CookieCapture.expect(&.{});
}

test "cookie #29: other repeated fields stay separate" {
    var conn: DefaultConn = .{};
    var r: CookieRequest = .{};
    try r.add("accept", "text/html");
    try r.addCookie("a=1", false);
    try r.add("accept", "text/plain");
    try r.addCookie("b=2", false);
    try r.add("cookie2", "x");
    try r.add("cookie2", "y");
    try r.send(&conn);
    try CookieCapture.expect(&.{
        .{ .name = "accept", .value = "text/html" },
        .{ .name = "cookie", .value = "a=1; b=2" },
        .{ .name = "accept", .value = "text/plain" },
        .{ .name = "cookie2", .value = "x" },
        .{ .name = "cookie2", .value = "y" },
    });
}
