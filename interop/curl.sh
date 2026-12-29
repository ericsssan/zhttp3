#!/bin/sh
# Make requests to the example server with curl over HTTP/3.
#
# Usage: interop/curl.sh <example-server> <curl>
#
# The server's log is not shown. PORT overrides the default 4433.
set -eu

server=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
curl=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
port=${PORT:-4433}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
url=https://localhost:$port
dir=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
cd "$dir"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout key.pem -out cert.pem -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null

"$server" --cert cert.pem --key key.pem --port "$port" 2>server.log &
pid=$!
tries=0
until grep -q 'listening on' server.log; do
    tries=$((tries + 1))
    if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 100 ]; then
        echo "server did not start"
        exit 1
    fi
    sleep 0.1
done

"$curl" --version | head -n 1
{ echo "### curl over HTTP/3"; echo; "$curl" --version | head -n 1; echo; } >>"$summary"

h3() {
    "$curl" -q --http3-only --silent --show-error --max-time 20 \
        --resolve "localhost:$port:127.0.0.1" --cacert cert.pem "$@"
}

status=0
result() {
    echo "$1: $2"
    echo "- $1: $2" >>"$summary"
    [ "$1" = pass ] || status=1
}

# check <name> <status> <body file, or - for any> <curl arguments>...
check() {
    name=$1 want=$2 body=$3
    shift 3
    : >body
    code=0
    got=$(h3 --output body --write-out '%{http_version} %{http_code}' "$@") || code=$?
    if [ "$code" = 0 ] && [ "$got" = "3 $want" ] && { [ "$body" = - ] || cmp -s body "$body"; }; then
        result pass "$name"
    elif [ "$code" = 0 ] && [ "$got" = "3 $want" ]; then
        result FAIL "$name (response body differs, received $(wc -c <body | tr -d ' ') bytes)"
    else
        result FAIL "$name (got HTTP ${got:-nothing}, curl exit $code)"
    fi
}

: >empty
printf 'ok\n' >ok
printf 'not found' >missing
# The longest value the key/value handler stores.
head -c 1024 /dev/zero | tr '\0' v >value
{ printf 'big='; cat value; } >form

check "GET" 200 ok "$url/healthz"
check "HEAD" 200 - --head "$url/healthz"
check "POST, 1 KiB body" 204 empty --data-binary @form "$url/v1/set"
check "GET, 1 KiB response" 200 value "$url/v1/get?key=big"
check "GET, unknown key" 404 missing "$url/v1/get?key=none"
check "GET, unknown path" 404 empty "$url/nope"

# Numbered lines make it possible to detect missing, repeated or reordered bytes.
awk 'BEGIN { for (i = 0; i < 4096; i++) printf "%05d\n", i }' >payload
# Stream the upload in rate-limited chunks. Verify the actual HTTP/3 framing
# in the server log because QUIC may split even a single DATA frame.
check "POST and 24 KiB echo (byte comparison)" 200 payload \
    --request POST --upload-file payload --limit-rate 8K --max-filesize 24576 "$url/echo"
if framing=$(grep -o 'received 24576 body bytes across [0-9][0-9]* DATA frames' server.log); then
    result pass "multi-frame POST ($framing)"
else
    result FAIL "multi-frame POST (no 24 KiB body with multiple DATA frames)"
fi

# More requests than the server allows streams open at once, so it has to
# raise the limit along the way.
# --fail-early, or the exit status would be that of the last request alone.
code=0
got=$(h3 --fail-early --output /dev/null --write-out '%{http_code} %{num_connects}\n' \
    "$url/healthz?n=[1-100]") || code=$?
ok=$(echo "$got" | grep -c '^200 ' || true)
connects=$(echo "$got" | awk '{ n += $2 } END { print n + 0 }')
if [ "$code" = 0 ] && [ "$ok" = 100 ] && [ "$connects" = 1 ]; then
    result pass "100 requests on one connection"
else
    result FAIL "100 requests on one connection ($ok succeeded, $connects connections, curl exit $code)"
fi

if ! kill -TERM "$pid" 2>/dev/null || ! wait "$pid"; then
    result FAIL "server shutdown"
fi
pid=
exit "$status"
