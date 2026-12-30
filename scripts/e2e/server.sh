#!/bin/sh
# The KyDrive server for EndToEndTest: the pinned server source, its real handler and an encrypted workspace.
#   server.sh start DIR   starts it in the background; writes origin, identity, trust.json and ca.pem to DIR
#   server.sh stop DIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
what=${1:?start or stop}
mkdir -p "${2:?directory}"
dir=$(cd "$2" && pwd)

case $what in
start)
    rm -rf "$dir/src" "$dir/ready"
    mkdir "$dir/src"
    # A copy: the submodule has to stay as it is pinned.
    git -C "$root/gocore/kydrive-server" archive HEAD | tar -x -C "$dir/src"
    cp "$here/phone_server_test.go.txt" "$dir/src/internal/api/phone_server_test.go"
    (cd "$dir/src" && go test -c -o "$dir/server" ./internal/api)
    cd "$dir/src/internal/api"
    KY_E2E_DIR="$dir" nohup "$dir/server" -test.run '^TestPhoneServer$' -test.timeout "${E2E_LIMIT:-60m}" >"$dir/server.log" 2>&1 &
    echo $! >"$dir/server.pid"
    tries=0
    until [ -e "$dir/ready" ]; do
        tries=$((tries + 1))
        if [ $tries -gt 60 ] || ! kill -0 "$(cat "$dir/server.pid")" 2>/dev/null; then
            cat "$dir/server.log" >&2
            echo "the server did not start" >&2
            exit 1
        fi
        sleep 1
    done
    echo "KyDrive is at $(cat "$dir/origin")"
    ;;
stop)
    kill "$(cat "$dir/server.pid")" 2>/dev/null || true
    ;;
*)
    echo "start or stop" >&2
    exit 2
    ;;
esac
