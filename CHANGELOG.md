# Changelog

## Unreleased

### Changed (breaking)

- Control-stream parsing uses explicit error sets. (#33, #37)
  - `frame.parseGoaway`, `frame.parseCancelPush`, and
    `frame.parseMaxPushId` return `PayloadError!u64`. Each takes a complete
    payload containing exactly one QUIC variable-length integer and returns
    `error.Malformed` if the integer is missing or truncated, or if bytes
    follow it.
  - `settings.decodePayload` returns `DecodeError!Settings`.
    `error.Incomplete` means an identifier/value pair is truncated.
    `error.DuplicateSetting` means a recognized identifier was repeated,
    and `error.ReservedSetting` means a complete pair used an
    HTTP/2-reserved identifier. Unknown identifiers are ignored.
  - `Connection.processControlBytes` returns `ControlError!usize`, with the
    number of bytes consumed on success. On error, the caller closes the
    connection using `controlErrorCode(err)`. Malformed single-integer
    payloads and incomplete SETTINGS pairs map to H3_FRAME_ERROR. Duplicate
    recognized settings and HTTP/2-reserved settings map to H3_SETTINGS_ERROR.
  - DATA, HEADERS, PUSH_PROMISE, and the HTTP/2-reserved frame types
    `0x02`, `0x06`, `0x08`, and `0x09` are fatal on the control stream.
    After the initial SETTINGS frame they map to H3_FRAME_UNEXPECTED.
    If any appears as the first frame, it maps to H3_MISSING_SETTINGS.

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

### Security

- Enforce `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2): a decoded
  request header section larger than the local setting fails with
  `error.HeaderSectionTooLarge` (the caller chooses the response, e.g. 431),
  and a response or PUSH_PROMISE larger than
  the peer's setting fails with `error.PeerFieldSectionTooLarge` instead of
  being sent (the caller chooses, e.g. a stream reset with H3_MESSAGE_ERROR). `fieldSectionSize` computes name + value + 32 per field. (#5)
- QPACK encoder stream: a name or value string whose declared length exceeds
  the dynamic table capacity is rejected from its length prefix with
  `error.StringTooLarge` (RFC 9204 §4.3.1, §4.3.2). The library does not
  map it to an error code; the caller closes the connection with
  QPACK_ENCODER_STREAM_ERROR (0x0201), instead of waiting for the bytes to be buffered. (#5)
- Control-stream and request-stream frame length limits were added in #33
  and #35; README now documents every limit. (#5)
