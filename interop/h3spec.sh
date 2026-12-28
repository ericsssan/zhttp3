#!/bin/sh
# Run h3spec against the example server and compare with the known failures.
#
# Usage: interop/h3spec.sh <example-server> <h3spec>
#
# The QUIC and TLS cases exercise zquic, the HTTP/3 and QPACK cases zhttp3 and
# the example server. Each group gets a fresh server and its own list of known
# failures. Fails on a failure that is not listed, or if the run is incomplete.
# The server's log is not shown. PORT overrides the default 4433.
set -eu
export LC_ALL=C.UTF-8

here=$(cd "$(dirname "$0")" && pwd)
server=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
h3spec=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
port=${PORT:-4433}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
dir=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
cd "$dir"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout key.pem -out cert.pem -days 1 -subj /CN=localhost 2>/dev/null

# Print a list under a heading, if it has any lines.
report() {
    [ -s "$2" ] || return 0
    echo "$1:"
    sed 's/^/  /' "$2"
    { echo; echo "**$1**"; echo; sed 's/^/- /' "$2"; } >>"$summary"
}

esc=$(printf '\033')
status=0
run() {
    group=$1 known=$here/$2 title=$3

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

    # h3spec exits non-zero when any case fails.
    "$h3spec" 127.0.0.1 "$port" --no-validate --match "$group" >raw 2>&1 || true
    # h3spec colors its output under GitHub Actions.
    sed "s/$esc\[[0-9;]*m//g" raw >out

    echo "== $title"
    grep -E '\[(✔|✘|‐)\]$' out || true
    totals=$(grep -E '^[0-9]+ examples?, [0-9]+ failures?' out || true)
    echo "$totals"
    { echo "### h3spec: $title"; echo; echo "${totals:-incomplete run}"; } >>"$summary"

    sed -n 's/^ *\(.*\) \[✘\]$/\1/p' out | sort >failed
    sed -n 's/^ *\(.*\) \[✔\]$/\1/p' out | sort >passed
    grep -v -e '^#' -e '^$' "$known" | sort >expected

    count=$(echo "$totals" | sed -n 's/.*, \([0-9]*\) failure.*/\1/p')
    if [ -z "$count" ] || [ "$count" -ne "$(wc -l <failed)" ] || [ ! -s passed ]; then
        echo "h3spec did not complete; its output starts:"
        head -n 20 out
        status=1
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "server exited during the run"
        status=1
    fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=

    comm -23 failed expected >new
    comm -12 passed expected >fixed
    comm -12 failed expected >old
    report "New failures" new
    report "Listed as known failures, but passing now" fixed
    report "Known failures" old
    echo >>"$summary"
    [ ! -s new ] || status=1
}

run "QUIC servers" known-failures-zquic.txt "QUIC and TLS (zquic)"
run "HTTP/3 servers" known-failures-zhttp3.txt "HTTP/3 and QPACK (zhttp3)"
exit "$status"
