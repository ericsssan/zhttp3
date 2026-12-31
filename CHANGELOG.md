# Changelog

## Unreleased

### Added

- HTTP/3 control stream openings send GREASE by default. They include one
  reserved setting in SETTINGS and one empty reserved frame after SETTINGS
  (RFC 9114 §7.2.4.1 and §7.2.8). The opening grows by at most six bytes
  on targets that use OS-backed randomness. Other targets, including
  freestanding targets, use `0x21` for both and add four bytes. Set
  `Config.grease` to `false` with `http3.Connection(.{ .grease = false })`
  to disable both. (#19)
- `examples/server.zig`, an HTTP/3 server on zquic using `http3.Connection`,
  the router and the key/value handler. `zig build example-server` builds it
  and `zig build run-example-server` runs it. zquic is a lazy dependency that
  packages depending on zhttp3 do not fetch. (#17)
- `qpack.encoder_stream.processInstruction` decodes the Duplicate instruction
  (RFC 9204 §4.3.4). (#15)
- `qpack.encoder_stream.processBytes` applies every complete instruction in a
  buffer and returns the bytes consumed. (#15)
- `Connection.processUniStream` and `Connection.uniStreamClosed` handle the
  unidirectional streams the client opens, with a `connection.UniStream` (also
  `http3.UniStream`) per stream. They read the stream type, process the control
  stream, identify the QPACK encoder and decoder streams, discard unknown and
  reserved types, and enforce one of each critical stream, no client push
  streams and no critical-stream closure (RFC 9114 §6.2, RFC 9204 §4.2).
  `connection.uniStreamAction` gives the code to close with. (#14)
- `connection.Action` (also `http3.Action`) says whether a failure closes the
  connection or resets the request stream, and with which code. (#10)
  - `controlAction` covers `processControlBytes`, and `requestAction` covers
    `processRequest` and `requestStarted`. `requestAction` also separates the
    two meanings of `Incomplete`.
  - `encoderStreamAction` maps QPACK encoder stream errors to
    QPACK_ENCODER_STREAM_ERROR.

### Changed (breaking)

- `qpack.DynamicTable.init` starts with capacity 0 instead of `max_capacity`
  (RFC 9204 §3.2.3). This is not a compile error: an `insert` before the
  capacity is raised returns `TableFull` at run time. A table filled by the
  peer's encoder stream gets its capacity from Set Dynamic Table Capacity. An
  encoder must call `setCapacity` and also send that instruction on its encoder
  stream before its first insert there, or a zhttp3 decoder rejects the insert
  and `encoderStreamAction` gives QPACK_ENCODER_STREAM_ERROR. (#63) The library
  has no writer for the instruction; with `cap` the new capacity:

  ```zig
  const len = try qpack.int.encode(&buf, 5, cap);
  buf[0] |= 0x20; // send buf[0..len]
  ```
- `qpack.encoder_stream.Error.TableError` is replaced by `InvalidCapacity`,
  `EntryTooLarge` and `OutOfSlots`, and `DynamicTable.insert` returns
  `OutOfSlots` rather than `TableFull` when no slot is free.
  `encoderStreamAction` maps `OutOfSlots` to H3_INTERNAL_ERROR and the other
  two to QPACK_ENCODER_STREAM_ERROR. An insert that evicts no longer fails for
  lack of a slot. (#15) The `scratch` buffer passed to
  `qpack.encoder_stream.processInstruction` must now be at least
  `table.max_capacity` bytes (previously `table.capacity`).
- Push promises and response content follow RFC 9114 §§4.1.2 and 4.6 and
  RFC 9110. (#54)
  - A push promise must be GET or HEAD, carry `:scheme` and `:authority` in
    `PushPromise.headers`, and have no `content-length` other than 0.
    Promises without them are no longer sent. For schemes other than http and
    https, userinfo in `:authority` is now accepted.
  - `processRequest` returns `InvalidResponse` for a `content-length` that is
    repeated, not a decimal number or different from the body length (except
    in replies to HEAD and 304 responses, which give the length a GET would
    have had); for a body in reply to HEAD or with status 204, 205 or 304; for
    a nonzero `content-length` with status 205; and for `content-length` with
    status 204 or in a 2xx reply to CONNECT.
  - `processRequest` returns `BufferTooSmall` for a `push_count` above
    `MAX_PUSH_PROMISES`.

- Request validation runs before dispatch after FIN. (#38)
  - The caller must cap its request buffer until FIN; see README Limits.
  - Huffman-decoded strings exceeding `Config.max_header_string_buf` now
    return `TooManyHeaders` instead of `InvalidHeaders`.
  - Trailers are decoded and discarded. QPACK decode failures return
    `InvalidHeaders`. A pseudo-header or Content-Length in trailers returns
    `InvalidFrame`. Trailer sections share the request's skipped-frame byte
    budget and have the same decoded field count, Huffman scratch and
    advertised field-section size limits as the initial headers.
  - Invalid, repeated or mismatched Content-Length returns `InvalidFrame`.
    The length comparison excludes CONNECT tunnel bytes.
  - `connection.requestErrorCode` maps request errors to wire codes. The new
    `H3Error` QPACK constants are `qpack_decompression_failed`,
    `qpack_encoder_stream_error` and `qpack_decoder_stream_error`.

- Malformed request pseudo-headers and invalid fields in request headers or
  trailers return `InvalidFrame` before dispatch, mapped to H3_MESSAGE_ERROR
  (RFC 9114 §§4.1.2, 4.2–4.4 and RFC 9110 §5.5). Pseudo-header checks
  cover method, scheme, path, and authority values. Field values reject
  leading and trailing space or tab and ASCII controls other than an interior
  tab (RFC 9114 §10.3). (#12)
- The authority of http, https and CONNECT requests is parsed as a host and
  port, whether it comes from `:authority` or, for http and https, from Host.
  (#24)
  - A port that is not a decimal number up to 65535, an unclosed or invalid
    IP literal in brackets, a bracket inside a registered name, an IPv6
    address without brackets or with a zone identifier, and text between `]`
    and the port return `InvalidFrame`, mapped to H3_MESSAGE_ERROR (RFC 3986
    §§3.2.2–3.2.3).
  - CONNECT without a port, with an empty one or with port 0 returns
    `InvalidFrame` (RFC 9114 §4.4, RFC 9110 §9.3.6).
  - An http or https push promise with such an `:authority` is left out of the
    response, and `buildPushPromise` returns `InvalidPushPromise` for it.
- `Request` exposes optional `scheme` and `authority`. For HTTP(S) requests
  without `:authority`, `authority` comes from the Host field. (#12)

- Control-stream parsing uses explicit error sets. (#33, #37)
  - `frame.parseGoaway`, `frame.parseCancelPush`, and
    `frame.parseMaxPushId` return `PayloadError!u64`. Each takes a complete
    payload containing exactly one QUIC variable-length integer and returns
    `error.Malformed` if the integer is missing or truncated, or if bytes
    follow it.
  - `settings.decodePayload` returns `DecodeError!Settings`.
    `error.Incomplete` means an identifier/value pair is truncated and its
    identifier is not reserved.
    `error.DuplicateSetting` means a recognized identifier was repeated,
    and `error.ReservedSetting` means an HTTP/2-reserved identifier was
    sent, with or without a value. Unknown identifiers are ignored.
  - `Connection.processControlBytes` returns `ControlError!usize`, with the
    number of bytes consumed on success. On error, the caller closes the
    connection using `controlErrorCode(err)`. Malformed single-integer
    payloads and incomplete SETTINGS pairs map to H3_FRAME_ERROR, except that
    a reserved identifier with a missing or truncated value maps to
    H3_SETTINGS_ERROR. Duplicate recognized settings and HTTP/2-reserved
    settings map to H3_SETTINGS_ERROR.
  - DATA, HEADERS, PUSH_PROMISE, and the HTTP/2-reserved frame types
    `0x02`, `0x06`, `0x08`, and `0x09` are fatal on the control stream.
    After the initial SETTINGS frame they map to H3_FRAME_UNEXPECTED.
    If any appears as the first frame, it maps to H3_MISSING_SETTINGS.
  - After an error, later `processControlBytes` calls return the same error
    and apply no more frames. (#37)
  - `processRequest` no longer uses up a push ID on a PUSH_PROMISE it cannot
    build: the next push gets the ID. If it returns an error, it also restores
    the next push ID. CANCEL_PUSH is checked against that counter as before,
    so IDs taken with `allocatePushId` directly are still accepted. (#37)

- GOAWAY follows RFC 9114 §5.2. (#8)
  - `Connection.requestStarted` and `Shutdown.requestStarted` now take the
    request's `stream_id`. They are valid while draining and return
    `error.RequestRejected` for a stream at or above the sent GOAWAY ID; the
    caller resets that stream with H3_REQUEST_REJECTED. A stream ID that is
    not client-initiated bidirectional is rejected.
  - `initiateShutdown` now takes a GOAWAY ID: the first request stream that
    will not be processed. It must be a multiple of 4, at most
    `max_goaway_id`, and never larger than a previous one. It no longer
    closes the connection by itself.
  - New `finishShutdown()` is required. Send GOAWAY with `max_goaway_id`,
    then with the real ID, then call `finishShutdown()`; the connection
    closes once nothing is in flight. Without it the connection never
    closes.

- Responses and push promises are validated before encoding. Fields are
  rejected, not rewritten. (#13)
  - `processRequest` returns `InvalidResponse` for a status outside 200–599,
    an uppercase or otherwise invalid field name, a value with a control
    character or leading or trailing space or tab, or a connection-specific
    field. Such responses were sent before (statuses above 999 failed with
    `BufferTooSmall`).
  - `buildPushPromise` returns `InvalidPushPromise` for a malformed method,
    path or field, and `processRequest` leaves that push out.
  - `Error` gains both members, so exhaustive switches on it need new arms.
- **Breaking:** `qpack.encoder_stream.processBytes` needs a buffer of
  `4 * table.max_capacity + 32` bytes, where it was
  `2 * table.max_capacity + 32`. With a smaller buffer than an instruction
  needs, it returns 0 with the buffer full and no error; close the connection
  then. (#62)
- `qpack.encoder_stream` checks a name against the table capacity less the 32
  bytes of an entry, and a value against what the name leaves of that (a
  Huffman-coded literal name counts at the shortest length it can decode to).
  Some entries that were refused with `EntryTooLarge` are now refused with
  `StringTooLarge`. (#62)

### Fixed

- A request with several `cookie` field lines reaches the handler with one
  `cookie` field, at the position of the first line and with the values joined
  with `; ` (RFC 9114 §4.2.1). `Headers.get("cookie")` returned only the first
  line before. The buffer for the joined value adds
  `max_request_header_block + max_header_string_buf + 2 * max_header_fields`
  bytes to each `Connection`, 20,608 with the default `Config`. (#29)
- `Headers.get()` uses the same length check as `Headers.items()`. (#36)
- QPACK encoder stream: the table capacity applies to the decoded length of a
  Huffman-coded name or value, not the coded length, so an entry that fits
  (RFC 9204 §3.2.1) is accepted however long its coded form is. See the buffer
  size under Changed. (#62)

### Security

- Enforce `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2): a decoded
  request header section larger than the local setting fails with
  `error.HeaderSectionTooLarge` (the caller chooses the response, e.g. 431),
  and a response or PUSH_PROMISE larger than
  the peer's setting fails with `error.PeerFieldSectionTooLarge` instead of
  being sent. `requestErrorCode` maps a response failure to H3_INTERNAL_ERROR.
  `fieldSectionSize` computes name + value + 32 per field. (#5)
- QPACK encoder stream: a name or value string whose declared length can only
  decode to more than the dynamic table capacity leaves for it is rejected from
  its length prefix with `error.StringTooLarge` (RFC 9204 §3.2.2), instead of
  waiting for the bytes to be buffered. `encoderStreamAction` maps it to
  QPACK_ENCODER_STREAM_ERROR. (#5)
- Control-stream and request-stream frame length limits were added in #33
  and #35; README now documents every limit. (#5)

### Added

- Fuzz targets for the QPACK, Huffman, HTTP/3 frame, SETTINGS, control-stream
  and request-stream parsers, run by `zig build fuzz` and in CI. (#9)
