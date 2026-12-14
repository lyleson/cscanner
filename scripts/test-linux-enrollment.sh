#!/usr/bin/env bash
# Run on a disposable Linux runner with the extracted DEB agent.
set -euo pipefail
umask 077
agent=${1:?pass the extracted agent path}
lab=$(mktemp -d)
pid=
cleanup() {
    if [[ -n "$pid" ]]; then
        if kill -0 "$pid" 2>/dev/null; then kill "$pid"; fi
        wait "$pid" || echo "server exited with status $?" >&2
    fi
    rm -rf "$lab"
}
trap cleanup EXIT
go build -o "$lab/server" ./cmd/cscanner-server
cd "$lab"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -keyout key.pem -out cert.pem
token=$(openssl rand -hex 24)
password=$(openssl rand -hex 24)
printf '{"tokens":[{"token":"%s","expires_at":"%s"}]}' "$token" "$(date -u -d '+1 hour' +%FT%TZ)" >tokens.json
printf '%s' "$password" | ./server -add-operator lab -users-file users.json
printf 'machine 127.0.0.1 login lab password %s\n' "$password" >netrc
url=https://127.0.0.1:18443
start_server() {
    ./server -addr 127.0.0.1:18443 -data-dir "$data" -users-file users.json \
        -enroll-token-file tokens.json -tls-cert cert.pem -tls-key key.pem &
    pid=$!
    curl -fsS --retry 5 --retry-connrefused --cacert cert.pem "$url/healthz"
    kill -0 "$pid"
}
check_fleet() {
    curl -fsS --cacert cert.pem --netrc-file netrc "$url/api/v1/devices" >fleet.json
    jq -e '(.devices | length) == 1 and (.devices | tostring | contains("catalogue_gap"))' fleet.json
    curl -fsS --cacert cert.pem --netrc-file netrc "$url/" >console.html
    local uuid
    uuid=$(jq -er '.devices[0].uuid | select(length > 0)' fleet.json)
    grep -qF "$uuid" console.html
    if [[ -f enrolled ]]; then
        test "$uuid" = "$(cat enrolled)"
    else
        printf '%s' "$uuid" >enrolled
    fi
}
data=data
start_server
test "$(curl -sS --cacert cert.pem -o /dev/null -w '%{http_code}' "$url/api/v1/devices")" = 401
args=(-server "$url" -server-ca "$lab/cert.pem" -state-dir "$lab/state" -once)
timeout 120 "$agent" "${args[@]}" -enroll-token "$token"
check_fleet
jq -e '.devices[0] | .platform == "linux" and .software_count > 0 and .syncs == 1' fleet.json
kill "$pid"
wait "$pid"
pid=
# A disconnected process must leave the collected results for the next process.
if timeout 120 "$agent" "${args[@]}" >offline.log 2>&1; then
    echo "sync unexpectedly succeeded without a server" >&2
    exit 1
fi
grep -qi 'connection refused' offline.log
jq -e '(.items | length) > 0' state/queue.json
./server -data-dir data -backup snapshot.tar.gz
./server -data-dir recovered -restore snapshot.tar.gz
data=recovered
start_server
check_fleet
jq -e '.devices[0].syncs == 1' fleet.json
timeout 120 "$agent" "${args[@]}"
check_fleet
jq -e '.devices[0].syncs == 2' fleet.json
jq -e '(.items | length) == 0' state/queue.json
