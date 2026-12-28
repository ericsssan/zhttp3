#!/bin/sh
# Run h3spec against the example server and compare with the known failures.
#
# Usage: interop/h3spec.sh <example-server> <h3spec>
#
# The QUIC and TLS cases exercise zquic, the HTTP/3 and QPACK cases zhttp3 and
# the example server. Each group gets a fresh server and its own list of known
# failures. Fails on a failure that is not listed, if the run is incomplete, if
# the number of cases or pending cases changes, if a listed case is missing or
# pending, or if the server does not stop cleanly.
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

# Stop the server, which should still be running and should exit with status 0.
stop_server() {
    if ! kill -TERM "$pid" 2>/dev/null; then
        echo "server exited during the run"
        status=1
    fi
    tries=0
    while kill -0 "$pid" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -ge 100 ]; then
            echo "server did not stop"
            kill -KILL "$pid" 2>/dev/null || true
            status=1
            break
        fi
        sleep 0.1
    done
    code=0
    wait "$pid" || code=$?
    if [ "$code" != 0 ]; then
        echo "server exit status $code"
        status=1
    fi
    pid=
}

esc=$(printf '\033')
status=0
# run <h3spec match> <known failures file> <title> <cases> <pending cases>
run() {
    group=$1 known=$here/$2 title=$3 want_examples=$4 want_pending=$5

    # The wait below must not see the previous server's line.
    : >server.log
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
    sed -n 's/^ *\(.*\) \[‐\]$/\1/p' out | sort >pending
    grep -v -e '^#' -e '^$' "$known" | sort >expected

    count=$(echo "$totals" | sed -n 's/.*, \([0-9]*\) failure.*/\1/p')
    if [ -z "$count" ] || [ "$count" -ne "$(wc -l <failed)" ] || [ ! -s passed ]; then
        echo "h3spec did not complete; its output starts:"
        head -n 20 out
        status=1
    fi
    examples=$(echo "$totals" | sed -n 's/^\([0-9]*\) example.*/\1/p')
    skipped=$(echo "$totals" | sed -n 's/.*, \([0-9]*\) pending.*/\1/p')
    if [ "${examples:-0}" != "$want_examples" ] || [ "${skipped:-0}" != "$want_pending" ]; then
        echo "expected $want_examples examples with $want_pending pending"
        echo "Expected $want_examples examples with $want_pending pending." >>"$summary"
        status=1
    fi
    stop_server

    comm -23 failed expected >new
    comm -12 passed expected >fixed
    comm -12 failed expected >old
    sort -u failed passed | comm -13 - expected >absent
    report "New failures" new
    report "Listed as known failures, but passing now" fixed
    report "Listed as known failures, but missing or pending" absent
    report "Known failures" old
    echo >>"$summary"
    [ ! -s new ] && [ ! -s absent ] || status=1
}

run "QUIC servers" known-failures-zquic.txt "QUIC and TLS (zquic)" 44 1
run "HTTP/3 servers" known-failures-zhttp3.txt "HTTP/3 and QPACK (zhttp3)" 42 0
exit "$status"
