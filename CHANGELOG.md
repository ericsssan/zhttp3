# Changelog

## Unreleased

### Security

- Enforce `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2): a decoded
  request header section larger than the local setting fails with
  `error.HeaderSectionTooLarge`, and a response or PUSH_PROMISE larger than
  the peer's setting fails with `error.PeerFieldSectionTooLarge` instead of
  being sent. `fieldSectionSize` computes name + value + 32 per field. (#5)
- QPACK encoder stream: a name or value string whose declared length exceeds
  the dynamic table capacity is rejected from its length prefix with
  `error.StringTooLarge` (QPACK_ENCODER_STREAM_ERROR, RFC 9204 §4.3.1,
  §4.3.2), instead of waiting for the bytes to be buffered. (#5)
- Control-stream and request-stream frame length limits were added in #33
  and #35; README now documents every limit. (#5)
