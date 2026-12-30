# zhttp3 — Design Document

> HTTP/3 framing, QPACK, and an opinionated server layer built on zquic.

---

## 1. Scope

zhttp3 implements the application layer of the HTTP/3 stack:

```
┌──────────────────────────────────────────────────────┐
│  src/server/   Server layer                          │
│                Handler(Request, Response)            │  ← protocol-agnostic
│                comptime router, middleware           │
├──────────────────────────────────────────────────────┤
│  src/http3/    HTTP/3 adapter          RFC 9114      │  ← translates between
│  src/qpack/    QPACK                   RFC 9204      │    wire and HTTP types
├──────────────────────────────────────────────────────┤
│  zquic         QUIC transport          RFC 9000      │  ← separate library
│                QUIC-TLS                RFC 9001      │
│                Loss detection + CC     RFC 9002      │
└──────────────────────────────────────────────────────┘
```

| Layer    | RFC      | Responsibility                              |
|----------|----------|---------------------------------------------|
| QPACK    | RFC 9204 | Header compression and decompression        |
| HTTP/3   | RFC 9114 | Request/response framing over QUIC streams  |
| Server   | —        | Router, handlers, middleware                |

zquic handles everything below: QUIC transport, TLS 1.3, loss recovery,
congestion control, flow control, connection management.

---

## 2. Layer Design

### QPACK (RFC 9204)

QPACK compresses HTTP headers using a static table (99 entries defined by
the spec) and an optional dynamic table updated via two dedicated QUIC
unidirectional streams (encoder stream, decoder stream).

```
Static table:   99 pre-defined header field entries — no streams needed
Dynamic table:  encoder sends updates on encoder stream
                decoder acknowledges on decoder stream
                blocked streams: requests waiting for dynamic table updates
```

Design decisions:
- Static table lookup: comptime perfect hash — zero runtime overhead
- Dynamic table: bounded size, configurable at connection setup
- Blocked streams: implement the blocking/unblocking protocol per RFC 9204
- Zero allocation for static-only requests (most requests in practice)

### HTTP/3 Framing (RFC 9114)

HTTP/3 maps HTTP semantics onto QUIC streams:

```
Client request:   opens a bidirectional QUIC stream
                  sends HEADERS frame (QPACK-compressed)
                  sends DATA frames (request body, if any)

Server response:  sends HEADERS frame on the same stream
                  sends DATA frames (response body)
                  closes stream

Control streams:  two unidirectional streams (client→server, server→client)
                  carry SETTINGS frame and other control frames

QPACK streams:    two unidirectional streams per side
                  encoder stream, decoder stream
```

Frame types handled:
```
DATA        (0x0)  — request/response body
HEADERS     (0x1)  — QPACK-compressed header block
CANCEL_PUSH (0x3)  — cancel a server push
SETTINGS    (0x4)  — connection-level settings
PUSH_PROMISE(0x5)  — server push
GOAWAY      (0x7)  — graceful shutdown signal
MAX_PUSH_ID (0xD)  — flow control for server push
```

Control-stream validation (`Connection.processControlBytes`). Every failure
is a connection error; `connection.controlAction(err)` returns
`close_connection` with the code. The error is sticky: later calls return it
and apply no more frames.

| Peer sends | Zig error | H3 error code |
|---|---|---|
| A first frame other than SETTINGS (§6.2.1) | `MissingSettings` | H3_MISSING_SETTINGS |
| A second SETTINGS frame (§7.2.4) | `DuplicateSettings` | H3_FRAME_UNEXPECTED |
| DATA, HEADERS or PUSH_PROMISE (§7.2.1, §7.2.2, §7.2.5) | `UnexpectedFrame` | H3_FRAME_UNEXPECTED |
| HTTP/2 frame type 0x02, 0x06, 0x08 or 0x09 (§7.2.8) | `UnexpectedFrame` | H3_FRAME_UNEXPECTED |
| GOAWAY, CANCEL_PUSH or MAX_PUSH_ID whose payload is not exactly one varint, including a length of 0 or over 8 (§7.1) | `InvalidFrame` | H3_FRAME_ERROR |
| SETTINGS payload that ends inside a pair with a non-reserved identifier (§7.1) | `InvalidFrame` | H3_FRAME_ERROR |
| A repeated known setting identifier, or HTTP/2 setting 0x00, 0x02–0x05 (§7.2.4, §7.2.4.1) | `InvalidSettings` | H3_SETTINGS_ERROR |
| A MAX_PUSH_ID lower than the previous one (§7.2.7) | `InvalidId` | H3_ID_ERROR |
| A GOAWAY ID higher than the previous one (§5.2) | `InvalidId` | H3_ID_ERROR |
| CANCEL_PUSH for a push ID not yet allocated (§7.2.3) | `InvalidId` | H3_ID_ERROR |
| SETTINGS longer than `max_settings_payload_len` (16 KiB) | `SettingsTooLarge` | H3_EXCESSIVE_LOAD |

Every frame header is checked before its payload is awaited. Disallowed frame
types and known frames with an impossible or oversized length are rejected
from the header alone. The caller needs room for 16 KiB + 16 bytes to present
the largest supported control frame in one slice. SETTINGS and request
PRIORITY_UPDATE can each carry 16 KiB, and the type and length varints can
each use eight bytes. `processUniStream` consumes the stream type as soon as
its varint is complete, even if the first frame is still incomplete. Unknown
frame payloads (including GREASE) are skipped as their bytes arrive.
`processControlBytes` counts them as consumed, and `control_skip_remaining`
tracks the rest across calls. Unknown setting identifiers are ignored. The
checks assume the peer is a client; direction checks for a client-side
connection (for example, rejecting MAX_PUSH_ID from a server) come with
client mode.

`Connection.processUniStream` checks the stream type and permits only one of
each critical stream. It records the kind in the caller's `UniStream` and
leaves QPACK instruction bytes unvalidated. `Connection` uses static-only
QPACK, so callers must advertise zero for both `qpack_max_table_capacity`
and `qpack_blocked_streams`. Pass the bytes arriving with FIN before calling
`uniStreamClosed` so the closure is classified using the received type.

Errors map to a `connection.Action`: `close_connection` (send
CONNECTION_CLOSE) or `reset_stream` (abort the request stream with
RESET_STREAM and STOP_SENDING), each carrying an `H3Error` — RFC 9114 §8,
RFC 9204 §6.

| Errors from | Action |
|---|---|
| `Connection.processUniStream`, `Connection.uniStreamClosed` | `connection.uniStreamAction(err)` |
| `Connection.processControlBytes` | `connection.controlAction(err)` |
| `Connection.processRequest`, `Connection.requestStarted` | `connection.requestAction(err, in_buf)` |
| `qpack.encoder_stream.processBytes`, `processInstruction` | `connection.encoderStreamAction(err)` |

`controlErrorCode` and `requestErrorCode` return the code alone.

Call `Connection.processRequest` after FIN. On the control stream `InvalidFrame`
identifies a malformed frame payload and maps to H3_FRAME_ERROR. On a
request stream it identifies malformed message semantics and maps to
H3_MESSAGE_ERROR.

If trailer validation fails, an error decoding the initial headers or
checking their field limits takes precedence over the trailer error.

Field-section limits are checked during decoding, before checking the fields
in that section. The adapter validates request pseudo-headers, including
authority and ordinary CONNECT, and applies lowercase token names, valid
field values, and connection-specific field restrictions to headers and
trailers. Then it dispatches a `Request` with the optional scheme and
authority. See RFC 9114 §§4.2–4.4 and RFC 9110 §§5.1, 5.5.

`authority.zig` parses the authority of http, https and CONNECT requests, and of
http and https push promises, as a host and port (RFC 3986 §§3.2.2–3.2.3).

`Incomplete` covers two conditions with different scope, so `requestAction`
takes the request bytes and checks whether they end inside a frame.

| Request-stream condition | Zig error | Wire code and scope |
|---|---|---|
| Malformed request pseudo-headers or fields, including invalid trailers or invalid, repeated or mismatched Content-Length (RFC 9114 §4.1.2) | `InvalidFrame` | H3_MESSAGE_ERROR, stream |
| QPACK decoding failure in either field section | `InvalidHeaders` | QPACK_DECOMPRESSION_FAILED, connection |
| Disallowed frame type or frame order | `UnexpectedFrame` | H3_FRAME_UNEXPECTED, connection |
| A frame cut off at FIN | `Incomplete` | H3_FRAME_ERROR, connection |
| Stream ends without HEADERS | `Incomplete` | H3_REQUEST_INCOMPLETE, stream |
| Encoded initial HEADERS, decoded field count or size, or Huffman scratch exceeds a limit | `HeaderBlockTooLarge`, `TooManyHeaders`, `HeaderSectionTooLarge` | H3_EXCESSIVE_LOAD, stream. The caller can send 431. |
| Total DATA exceeds the body limit | `BodyTooLarge` | H3_EXCESSIVE_LOAD, stream. The caller can send 413. |
| Trailers, unknown frame payloads and frame headers exceed the skip budget | `SkippedFramesTooLarge` | H3_EXCESSIVE_LOAD, connection |
| Local response exceeds output capacity or peer field section limit | `BufferTooSmall`, `PeerFieldSectionTooLarge` | H3_INTERNAL_ERROR, stream |
| Handler's status, fields or body would make the response malformed (RFC 9114 §4.1.2) | `InvalidResponse` | H3_INTERNAL_ERROR, stream |
| Request stream at or above the GOAWAY ID (§5.2), from `requestStarted` | `RequestRejected` | H3_REQUEST_REJECTED, stream |
| `requestStarted` called with a stream ID or in a state it does not accept | `ShutdownError` | H3_INTERNAL_ERROR, stream |

For standalone QPACK encoder-stream parsing, `processBytes` applies every
complete instruction and returns the bytes consumed. `processInstruction`
applies one and returns `Incomplete` until it has fully arrived, for which
`encoderStreamAction` returns null.

The table's capacity starts at zero (RFC 9204 §3.2.3), so no insert succeeds
before the peer's Set Dynamic Table Capacity. An insert with a literal or static
name is larger than the capacity; a Duplicate or a dynamic name reference has no
entry to refer to (`InvalidIndex`). Both close with QPACK_ENCODER_STREAM_ERROR.

| Encoder-stream condition | Zig error | Wire code |
|---|---|---|
| Capacity above the advertised maximum (RFC 9204 §4.3.1) | `InvalidCapacity` | QPACK_ENCODER_STREAM_ERROR |
| Entry larger than the current table capacity (§3.2.2), including when a string length prefix proves it cannot fit | `EntryTooLarge`, `StringTooLarge` | QPACK_ENCODER_STREAM_ERROR |
| Insufficient scratch space while decoding or copying an entry | `BufferTooSmall` | QPACK_ENCODER_STREAM_ERROR |
| Invalid static index, or a dynamic entry that was evicted or never inserted (§2.2.3, §3.1) | `InvalidIndex` | QPACK_ENCODER_STREAM_ERROR |
| Malformed integer or Huffman string | `Overflow`, `InvalidCode`, `EosInValue` | QPACK_ENCODER_STREAM_ERROR |
| No free slot for an entry that fits the capacity | `OutOfSlots` | H3_INTERNAL_ERROR |

A table with `max_capacity / 32` slots never returns `OutOfSlots`.

### Server Layer

The server layer is protocol-agnostic. Handlers have no knowledge of QUIC
streams, HTTP/3 frames, or QPACK. The HTTP/3 layer translates between the
wire protocol and HTTP-semantic types — handlers only ever see `Request` and
`Response`.

```
src/server/    Handler(Request, Response)    ← protocol-agnostic
                            ▲
src/http3/     QUIC streams → Request        ← adapter
               Response → QUIC streams
                            ▲
zquic          raw QUIC streams              ← transport
```

The HTTP/3 layer is responsible for:
- Parsing HEADERS frames (QPACK-decoded) → `Request`
- Reading DATA frames → request body
- Encoding `Response` headers → HEADERS frame (QPACK-encoded)
- Writing response body → DATA frames
- Managing stream lifecycle

The server layer never touches frame types, stream IDs, or QPACK state.

#### Request and Response types

```zig
pub const Request = struct {
    method:  []const u8,
    path:    []const u8,
    query:   []const u8,
    headers: Headers,
    body:    []const u8,
    scheme:  ?[]const u8 = null,
    authority: ?[]const u8 = null,
};

pub const Response = struct {
    status:  u16,
    headers: Headers,
    body:    []const u8,
};
```

No protocol details leak into these types. Handlers are independently
testable — pass a `Request`, assert on the `Response`, no network stack needed.

#### Comptime router

Routes are registered at compile time. The router is a perfect hash table
computed at build time — zero runtime dispatch overhead, no heap allocation,
no string comparison in the hot path.

```zig
const router = comptime Router.init(.{
    .{ "GET",  "/v1/get",    kvGet  },
    .{ "POST", "/v1/set",    kvSet  },
    .{ "GET",  "/healthz",   health },
});
```

Unknown routes return 404 with no allocation. The router is a compile-time
constant — not a data structure built at startup.

#### Handler interface

```zig
pub const Handler = *const fn (req: *const Request, res: *Response) void;
```

Handlers operate on pre-allocated buffers provided by the server. No
allocator in the handler signature — no allocation in the hot path.

#### Middleware chain

Middleware wraps handlers. Resolved at compile time — no runtime linked list,
no vtable, no heap allocation.

```zig
const chain = comptime Middleware.chain(.{
    logMiddleware,
    authMiddleware,
    router.handler(),
});
```

---

## 3. Implementation Roadmap

### Phase 1: QPACK
- Static table lookup (comptime perfect hash)
- Dynamic table (encoder/decoder streams)
- Blocked stream handling
- **Milestone**: QPACK encode/decode passes RFC 9204 test vectors

### Phase 2: HTTP/3 framing
- Frame parsing and serialisation (DATA, HEADERS, SETTINGS, GOAWAY)
- Control stream setup
- Request/response lifecycle over QUIC streams
- **Milestone**: HTTP/3 response to `curl --http3`

### Phase 3: Server layer
- Comptime router
- Handler interface
- Middleware chain
- In-memory KV handler (benchmark endpoint)
- **Milestone**: loopback benchmark, compare vs Node.js / Bun / Go fasthttp

### Phase 4: Server push + GOAWAY
- Server push (PUSH_PROMISE frames)
- Graceful shutdown via GOAWAY
- **Milestone**: clean shutdown under load, no dropped requests
