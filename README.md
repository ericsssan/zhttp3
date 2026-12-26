# zhttp3

HTTP/3 framing, QPACK header compression, and an opinionated server layer in Zig.

> **Status: pre-release / active development.** The HTTP/3 connection uses
> static-only QPACK. Callers provide their own QUIC transport, with
> [zquic](https://github.com/ericsssan/zquic) as one option. See the
> [roadmap](#roadmap) for current coverage.

---

## Overview

zhttp3 implements the application layer of the HTTP/3 stack:

```
┌──────────────────────────────────────────────────────┐
│  src/server/   Handler(Request, Response)            │  ← protocol-agnostic
│                comptime router, middleware          │
├──────────────────────────────────────────────────────┤
│  src/http3/    HTTP/3 framing          RFC 9114      │  ← translates between
│  src/qpack/    QPACK                   RFC 9204      │    wire and HTTP types
├──────────────────────────────────────────────────────┤
│                QUIC transport          RFC 9000      │  ← supplied by caller
└──────────────────────────────────────────────────────┘
```

Handlers are protocol-agnostic — they only see `Request` and `Response`.
No frame types, stream IDs, or QPACK state ever reaches handler code.

---

## Goals

- RFC-correct QPACK (RFC 9204) and HTTP/3 (RFC 9114) implementation in pure Zig
- Zero allocation in the hot path (pre-allocated buffers throughout)
- Comptime router with perfect hash — no runtime dispatch
- Pluggable handler ABI: Zig native, C/C++/Rust via `.so`, or WASM via wasmtime

---

## Usage

### Zig

Add the dependency from your Zig project:

```sh
zig fetch --save=zhttp3 https://github.com/ericsssan/zhttp3/archive/refs/heads/main.tar.gz
```

Use a commit archive URL to pin a specific revision. In `build.zig`, add the
modules your executable uses:

```zig
const zhttp3 = b.dependency("zhttp3", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("qpack", zhttp3.module("qpack"));
exe.root_module.addImport("http3", zhttp3.module("http3"));
exe.root_module.addImport("server", zhttp3.module("server"));
```

Import them in Zig with `@import("qpack")`, `@import("http3")`, and
`@import("server")`. The `http3` connection accepts handlers defined with
`server.Request` and `server.Response`. Call `req.priority()` in a handler to
read the client's [RFC 9218](https://www.rfc-editor.org/rfc/rfc9218) Priority
header as a `server.Priority`. Urgency ranges from 0 (highest) to 7 (lowest).
The defaults are urgency 3 and incremental false.

After feeding the client control stream to `processControlBytes`, use
`conn.requestPriorityUpdate(stream_id)` to look up the last valid request-stream
`PRIORITY_UPDATE` hint. This optional hint is separate from the Priority header
that `Request.priority()` reads. The embedder decides how to use these values
when scheduling responses.

A hint can arrive before the request stream opens. It remains available after
the stream closes until a later valid update replaces it, the connection evicts
it, or the connection is torn down. The connection keeps hints for the 16 most
recently updated request streams. Embedders that know the QUIC stream limit can
set and update `conn.max_client_request_streams` to the cumulative number of
client-initiated bidirectional streams permitted. Push priority updates are
currently ignored.

For a request with two or more non-empty DATA frames, `processRequest` joins
their payloads in order in a buffer owned by the connection. The handler's
`req.body` slice borrows that buffer until the next `processRequest` call on
the same connection, provided the connection stays alive at the same address.
Copy the bytes during the handler if you need to keep them longer. With a
single non-empty DATA frame, `req.body` borrows the caller's input buffer.

Call `processRequest` for dispatch after receiving FIN from the peer. It
decodes and discards trailers and checks that any `content-length` is a
single decimal value matching the total DATA length. CONNECT tunnel bytes are
excluded from the comparison. Omit Content-Length when forwarding a CONNECT
request.

Before dispatch, `processRequest` checks pseudo-header order, presence, and
values. The method must be a token. A URI scheme starts with an ASCII letter
and can then contain letters, digits, `+`, `-`, or `.`. For every scheme,
`:path` must start with `/` or be exactly `*` for OPTIONS, and cannot
contain space, tab, or `#`.

For `http`, `https`, and ordinary CONNECT, the authority must contain a
host and no userinfo. For every scheme, `:authority` cannot contain spaces,
tabs, `/`, `?`, `#`, or backslashes. Other schemes allow userinfo in
`:authority`. For `http` and `https`, `:authority` and Host must match byte
for byte when both are present (RFC 9114 §§4.2–4.4 and RFC 9110
§§4.2.1–4.2.2, 9.1).

In headers and trailers, field names must be lowercase tokens. Field values
cannot contain leading or trailing space or tab, or ASCII controls other
than an interior tab. Connection-specific fields are rejected, with
`te: trailers` allowed in initial headers (RFC 9114 §§4.2, 10.3 and RFC
9110 §§5.1, 5.5).

`Request.scheme` and `Request.authority` are optional slices borrowed for the
handler call. For HTTP(S), `authority` falls back to Host when `:authority`
is absent. Ordinary CONNECT has no scheme.

If trailer validation fails, an error decoding the initial headers or
checking their field limits takes precedence. This includes `TooManyHeaders`
and `HeaderSectionTooLarge`.

Use `connection.requestErrorCode(err)` for request errors. `InvalidFrame`
is a stream error (H3_MESSAGE_ERROR) for a malformed request field section
or invalid, repeated or mismatched Content-Length (RFC 9114 §4.1.2).
`InvalidHeaders` (QPACK_DECOMPRESSION_FAILED) and `UnexpectedFrame`
(H3_FRAME_UNEXPECTED) close the connection. `InvalidResponse`,
`PeerFieldSectionTooLarge` and `BufferTooSmall` come from the response, after
the handler has run, and map to H3_INTERNAL_ERROR. The helper maps `Incomplete`
to H3_REQUEST_INCOMPLETE. The same error covers missing HEADERS and a frame
cut off at FIN. If a frame was cut off at FIN, the caller must close the
connection with H3_FRAME_ERROR.

To tell the two apart after `Incomplete`, walk the buffer from offset 0. While
`offset < buf.len`, call `frame.parseHeader(buf[offset..])`. If it returns
`error.Incomplete`, or `hdr.payload_len > buf.len - offset - hdr.header_len`,
a frame was cut off at FIN. Otherwise add `hdr.header_len + hdr.payload_len`
to `offset`. If the walk reaches the end of the buffer, no HEADERS frame
arrived.

### Limits

Request limits apply when `processRequest` runs after FIN. Until FIN, stop
buffering, reset the stream and send STOP_SENDING, both with
H3_EXCESSIVE_LOAD, once its byte count exceeds
`16 + max_request_header_block + max_request_body_size + max_request_skipped_size`
(about 96 KiB by default). No accepted request is longer. The 16 bytes cover
the maximum type and length prefix of the initial HEADERS frame.

Control-stream payload limits are checked by `processControlBytes` from each
frame's length prefix, before the payload is buffered.

| Limit | Default | Over the limit |
|-------|---------|----------------|
| Control-stream PRIORITY_UPDATE payload (request streams) (`max_priority_update_payload_len`) | 16 KiB | `PriorityUpdateTooLarge` → H3_EXCESSIVE_LOAD |
| Control-stream SETTINGS payload (`max_settings_payload_len`) | 16 KiB | `SettingsTooLarge` → H3_EXCESSIVE_LOAD |
| GOAWAY / MAX_PUSH_ID / CANCEL_PUSH payload | 8 bytes | `InvalidFrame` → H3_FRAME_ERROR |
| Unknown control-stream frames | skipped as they arrive | never buffered |
| Initial request HEADERS block (`Config.max_request_header_block`) | 16 KiB | `HeaderBlockTooLarge` → 431 or stream reset with H3_EXCESSIVE_LOAD |
| Decoded field count (`Config.max_header_fields`) | 64 per header or trailer section | `TooManyHeaders` → 431 or stream reset with H3_EXCESSIVE_LOAD |
| Huffman-decoded names and values (`Config.max_header_string_buf`) | 4 KiB per header or trailer section | `TooManyHeaders` → 431 or stream reset with H3_EXCESSIVE_LOAD |
| Request body (`Config.max_request_body_size`) | 64 KiB | `BodyTooLarge` → 413 or stream reset with H3_EXCESSIVE_LOAD |
| Encoded trailers, unknown payloads and frame headers other than the initial HEADERS (`Config.max_request_skipped_size`) | 16 KiB per request | `SkippedFramesTooLarge` → connection close with H3_EXCESSIVE_LOAD |
| Decoded header or trailer section vs our `max_field_section_size` (RFC 9114 §4.2.2) | unlimited unless set | `HeaderSectionTooLarge` → 431 or stream reset with H3_EXCESSIVE_LOAD |
| Response / PUSH_PROMISE field section vs the peer's `max_field_section_size` | peer's setting | `PeerFieldSectionTooLarge`; `requestErrorCode` maps response failures to H3_INTERNAL_ERROR |
| QPACK encoder-stream name/value string vs table capacity (RFC 9204 §4.3) | table capacity | `StringTooLarge`; the library does not map it, so the caller closes the connection with QPACK_ENCODER_STREAM_ERROR (0x0201) |

Notes:

- `Config.max_header_string_buf` is a compile-time scratch capacity. Only
  Huffman-decoded strings use it. Raw literals borrow the input buffer, and
  static table entries borrow the table. This capacity can be exceeded even
  when the encoded block fits `Config.max_request_header_block`. The QPACK
  decoder returns `BufferTooSmall`, which `processRequest` maps to
  `TooManyHeaders`, the same error used for field count limits.
- zhttp3 has no client request encoder, so outgoing requests are not checked
  against a field-section limit.
- `qpack_blocked_streams` is 0, so the decoder never holds blocked header
  blocks while it waits for encoder-stream inserts.

### Responses

`processRequest` checks what the handler returns and does not rewrite it. The
status must be 200–599. Field names must be lowercase tokens, values cannot
have leading or trailing space or tab or ASCII controls other than an interior
tab, and connection-specific fields (`connection`, `keep-alive`,
`proxy-connection`, `te`, `transfer-encoding`, `upgrade`) are not allowed.

`content-length` must be a single decimal value equal to the body length. A
reply to HEAD and a 204, 205 or 304 response must have an empty body, so a
handler that serves HEAD has to leave `body` empty. A reply to HEAD and a 304
may give the length a GET would have had. A 204 cannot have `content-length`,
and a 205, including in reply to HEAD, can only give 0. A 2xx reply to CONNECT cannot have
`content-length`; its body is sent as tunnel data (RFC 9110 §§8.6, 9.3, 15).

A response that breaks these rules returns `InvalidResponse` before anything
is written; reset the stream with H3_INTERNAL_ERROR. A `headers.len` or
`push_count` over its maximum returns `BufferTooSmall`.

A push promise must be a GET or HEAD with a path that starts with `/`. Add
`:scheme` and `:authority` to `PushPromise.headers` before any other field:

```zig
const push = res.addPush("GET", "/style.css") catch return;
push.headers.add(":scheme", "https") catch unreachable;
push.headers.add(":authority", "example.com") catch unreachable;
```

A promise without both is dropped, and the response is still sent. The two
fields count toward the 64 in `PushPromise.headers`, which leaves 62 for
others. The caller writes the pushed response; for a HEAD promise, send no
DATA.

`:authority` cannot be empty and follows the request rules above: `http` and
`https` need a host and no userinfo. A Host field must equal it.
`content-length`, if present, must be a single 0. Other fields follow the
request rules. An invalid promise is left out and the response is still sent
(RFC 9114 §§4.3.1, 4.6).

---

## Roadmap

| Phase | Scope | Status |
|-------|-------|--------|
| 1 | QPACK | Static encoding and decoding, Huffman, and dynamic table primitives are available. The connection uses static-only encoding and decoding. |
| 2 | HTTP/3 framing — DATA, HEADERS, SETTINGS, GOAWAY, control streams | ✅ Done |
| 3 | Server layer — comptime router, handler interface, middleware | ✅ Done |
| 4 | Server push + graceful shutdown — PUSH_PROMISE, push streams, GOAWAY state machine | ✅ Done |
| 5 | Connection layer | `Connection` ties together static QPACK, framing, and server dispatch. The caller supplies QUIC transport. |

See the [implementation roadmap](DESIGN.md#3-implementation-roadmap) for design goals and milestones.

---

## Development

Requirements: Zig 0.17.0 or later.

```sh
git clone https://github.com/ericsssan/zhttp3.git
cd zhttp3
zig build test
```

---

## Architecture

See [DESIGN.md](DESIGN.md) for the full design document.

---

## License

MIT — see [LICENSE](LICENSE).
