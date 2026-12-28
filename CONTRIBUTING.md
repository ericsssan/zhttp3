# Contributing to zhttp3

zhttp3 is early-stage software. Contributions are welcome.

## Before You Start

- Check the [open issues](https://github.com/ericsssan/zhttp3/issues) to avoid duplicate work.
- For significant changes, open an issue first to discuss the approach.

## Development Setup

Requirements: Zig 0.17.0 or later.

```sh
git clone https://github.com/ericsssan/zhttp3.git
cd zhttp3
zig build test
```

Building in this repository fetches
[zquic](https://github.com/ericsssan/zquic), the QUIC library of the
[example server](examples/server.zig). Projects that depend on zhttp3 do not
fetch it.

Fuzz targets are the tests named `fuzz: ...`. `zig build fuzz` runs them on
their seed inputs, and `--fuzz=<N>` mutates them for about N runs each:

```sh
zig build fuzz --fuzz=200K
```

A failing target prints a stack trace and a line such as

```
error: test 'fuzz.test.fuzz: request stream' exited with code 1; input saved to '.zig-cache/f/crash'
```

(or `terminated with signal ...` after a panic). With `--fuzz`, Zig 0.17.0 can
exit 0 after such a failure, so the exit code alone is not enough: a run passed
only if no line of its output starts with `error:`.

If a target saves an input, report it privately as described in
[SECURITY.md](SECURITY.md). Do not attach it to a public issue.

CI also runs the example server against
[h3spec](https://github.com/kazu-yamamoto/h3spec) and against curl and quic-go
over HTTP/3. To do the same locally, build the server and the quic-go client,
then pass each script the tool to test with:

```sh
zig build example-server
(cd interop/quic-go && go build -mod=readonly -o ../../zig-out/bin/quic-go-client .)
interop/h3spec.sh zig-out/bin/example-server /path/to/h3spec
interop/curl.sh zig-out/bin/example-server /path/to/curl
interop/quic-go.sh zig-out/bin/example-server zig-out/bin/quic-go-client
```

[The workflow](.github/workflows/interop.yml) names the versions it uses.
h3spec cases that fail today are listed in `interop/known-failures-*.txt`. A
failure that is not listed fails the job. When a change fixes a listed case,
remove its line.

Use Zig 0.17.0, the version pinned in CI, to run the same formatting check locally.

```sh
zig fmt --check src examples build.zig build.zig.zon
```

## Code Style

- Follow the style of the surrounding code.
- No allocations in hot paths — the design is pre-allocated buffers.
- Every new module must have tests. Run `zig build test` before submitting.
- Zig `std.debug.assert` for invariants, not runtime errors.

## Pull Request Process

1. Fork the repo and create a branch: `git checkout -b your-feature`
2. Write tests that cover your changes.
3. Ensure `zig build test` passes.
4. Open a PR with a clear description of what and why.

## RFC Compliance

All QPACK and HTTP/3 behavior must match the relevant RFCs:
- [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) — HTTP/3
- [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) — QPACK
- [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541) — HPACK (Huffman table)

When in doubt, the RFC is authoritative.
