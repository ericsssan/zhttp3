#!/bin/sh
# Start the example server and expect a 200 from /healthz.
#
# Usage: examples/smoke-test.sh <example-server> [<zquic client>]
#
# Uses curl if it speaks HTTP/3, else the zquic client, which fails on any
# status but 200. PORT overrides the default 4433.
set -eu

server=$1
client=${2:-}
port=${PORT:-4433}
dir=$(mktemp -d)
pid=
cleanup() {
    status=$?
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    if [ "$status" -ne 0 ] && [ -f "$dir/server.log" ]; then tail -n 20 "$dir/server.log"; fi
    rm -f "$dir/key.pem" "$dir/cert.pem" "$dir/server.log" "$dir/healthz"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null

"$server" --cert "$dir/cert.pem" --key "$dir/key.pem" --port "$port" 2>"$dir/server.log" &
pid=$!
tries=0
until grep -q 'listening on' "$dir/server.log"; do
    kill -0 "$pid" 2>/dev/null || { echo "server did not start"; exit 1; }
    tries=$((tries + 1))
    [ "$tries" -lt 100 ] || { echo "server did not start in 10 s"; exit 1; }
    sleep 0.1
done

if curl --version | grep -q HTTP3; then
    code=$(curl --http3-only --silent --show-error --max-time 20 --cacert "$dir/cert.pem" \
        --output "$dir/healthz" --write-out '%{http_code}' "https://localhost:$port/healthz")
    [ "$code" = 200 ] || { echo "/healthz returned $code"; exit 1; }
elif [ -n "$client" ]; then
    TESTCASE=http3 REQUESTS="https://127.0.0.1:$port/healthz" DOWNLOADS="$dir" \
        SERVER_NAME=localhost CA_BUNDLE="$dir/cert.pem" timeout 30 "$client"
else
    echo "curl has no HTTP/3 support and no zquic client was given"
    exit 1
fi
[ "$(cat "$dir/healthz")" = ok ] || { echo "unexpected /healthz body"; exit 1; }

# A signal shuts the server down cleanly.
kill -TERM "$pid"
wait "$pid" || { echo "server exited with an error"; exit 1; }
pid=
echo "smoke test passed: GET /healthz returned 200"
