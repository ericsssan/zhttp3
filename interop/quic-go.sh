#!/bin/sh
# Usage: interop/quic-go.sh <example-server> <quic-go-client>
# PORT overrides the default 4433.
set -eu

server=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
client=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
port=${PORT:-4433}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
dir=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
cd "$dir"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout key.pem -out cert.pem -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 2>/dev/null

"$server" --cert cert.pem --key key.pem --port "$port" 2>server.log &
pid=$!
tries=0
until grep -q 'listening on' server.log; do
    tries=$((tries + 1))
    if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 100 ]; then
        echo "server did not start" >&2
        cat server.log >&2
        exit 1
    fi
    sleep 0.1
done

status=0
"$client" "127.0.0.1:$port" cert.pem >results 2>&1 || status=$?
if framing=$(grep -o 'received 24576 body bytes across [0-9][0-9]* DATA frames' server.log); then
    echo "multi-frame POST passed ($framing)" >>results
else
    echo "FAIL: multi-frame POST (no 24 KiB body with multiple DATA frames)" >>results
    status=1
fi
if ! kill -TERM "$pid" 2>/dev/null || ! wait "$pid"; then
    echo "FAIL: server shutdown" >>results
    status=1
fi
pid=
cat results
{ echo '### quic-go over HTTP/3'; echo; sed 's/^/- /' results; } >>"$summary"
exit "$status"
