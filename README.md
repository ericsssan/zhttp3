# zhttp3

HTTP/3 framing, QPACK header compression, and an opinionated server layer,
built on [zquic](https://github.com/ericsssan/zquic).

> **Status: pre-release / active development.** Phases 1–5 complete.
> Not ready for production use.

---

## Overview

zhttp3 implements the application layer of the HTTP/3 stack:

```
┌──────────────────────────────────────────────────────┐
│  src/server/   Handler(Request, Response)            │  ← protocol-agnostic
│                comptime router, middleware, C API    │
├──────────────────────────────────────────────────────┤
│  src/http3/    HTTP/3 framing          RFC 9114      │  ← translates between
│  src/qpack/    QPACK                   RFC 9204      │    wire and HTTP types
├──────────────────────────────────────────────────────┤
│  zquic         QUIC transport          RFC 9000      │  ← separate library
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
- Designed for modern hardware (AES-NI, io_uring) via the underlying zquic transport

---

## Usage

### Zig

`build.zig.zon`:
```zig
.dependencies = .{
    .zhttp3 = .{
        .url = "https://github.com/ericsssan/zhttp3/archive/refs/tags/v0.1.0.tar.gz",
        .hash = "...",
    },
},
```

`build.zig`:
```zig
// Full server
exe.root_module.addImport("zhttp3", b.dependency("zhttp3", .{}).module("server"));

// HTTP/3 framing + QPACK only
exe.root_module.addImport("http3", b.dependency("zhttp3", .{}).module("http3"));
```

### C / C++

```sh
# Build produces libzhttp3.a and libzhttp3.so
# Include: include/zhttp3.h
# Link: -lzhttp3 -lzquic
```

### Limits

A peer cannot make zhttp3 buffer unbounded data. Limits on input are checked
from a length prefix, before the bytes it announces are held. Two rows work
differently. The decoded request field-section check runs after QPACK decoding,
on a block whose size `Config.max_request_header_block` has already capped.
The peer field-section check applies to what we send, not to what we receive.

| Limit | Default | Over the limit |
|-------|---------|----------------|
| Control-stream SETTINGS payload (`max_settings_payload_len`) | 16 KiB | `SettingsTooLarge` → H3_EXCESSIVE_LOAD |
| GOAWAY / MAX_PUSH_ID / CANCEL_PUSH payload | 8 bytes | `InvalidFrame` → H3_FRAME_ERROR |
| Unknown control-stream frames | skipped as they arrive | never buffered |
| Request HEADERS block (`Config.max_request_header_block`) | 16 KiB | `HeaderBlockTooLarge` |
| Request body (`Config.max_request_body_size`) | 64 KiB | `BodyTooLarge` |
| Unknown frames + trailers per request (`Config.max_request_skipped_size`) | 16 KiB | `SkippedFramesTooLarge` |
| Decoded request field section vs our `max_field_section_size` (RFC 9114 §4.2.2) | unlimited unless set | `HeaderSectionTooLarge`; the caller chooses the response, e.g. 431 or a stream reset |
| Response / PUSH_PROMISE field section vs the peer's `max_field_section_size` | peer's setting | `PeerFieldSectionTooLarge`, nothing is sent; the caller chooses, e.g. reset the stream with H3_MESSAGE_ERROR |
| QPACK encoder-stream name/value string vs table capacity (RFC 9204 §4.3) | table capacity | `StringTooLarge`; the library does not map it, so the caller closes the connection with QPACK_ENCODER_STREAM_ERROR (0x0201) |

Notes:

- zhttp3 has no client request encoder, so outgoing requests are not checked
  against a field-section limit.
- `qpack_blocked_streams` is 0, so the decoder never holds blocked header
  blocks while it waits for encoder-stream inserts.

---

## Roadmap

| Phase | Scope | Status |
|-------|-------|--------|
| 1 | QPACK — static table, Huffman, integer/string encoding, encoder/decoder | ✅ Done |
| 2 | HTTP/3 framing — DATA, HEADERS, SETTINGS, GOAWAY, control streams | ✅ Done |
| 3 | Server layer — comptime router, handler interface, middleware | ✅ Done |
| 4 | Server push + graceful shutdown — PUSH_PROMISE, push streams, GOAWAY state machine | ✅ Done |
| 5 | Connection layer — QPACK + framing + server dispatch wired into a single Connection type | ✅ Done |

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
