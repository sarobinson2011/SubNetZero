#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export LC_ALL=C
unset DOCKER_CONTEXT COMPOSE_PROFILES
docker_local=(docker --host unix:///var/run/docker.sock)
compose=("${docker_local[@]}" compose -p steve-vn -f docker-compose.yml --env-file /dev/null)
web_ip=172.28.231.10
db_ip=172.28.232.20

fail() { printf '%s\n' "$*" >&2; exit 1; }

check_engine() {
    [[ $(uname -s) == Linux ]] || fail "Use native Docker Engine on Linux."
    local security version dependency
    for dependency in docker python3 ip; do
        command -v "$dependency" >/dev/null || fail "Missing required command: $dependency"
    done
    security=$("${docker_local[@]}" info --format '{{json .SecurityOptions}}')
    [[ $security != *rootless* ]] || fail "Use a local rootful Docker Engine."
    version=$("${docker_local[@]}" version --format '{{.Server.Version}}')
    (( ${version%%.*} >= 28 )) || fail "Docker Engine 28 or newer is required."
}

container_checks() {
    local phase=$1 listed
    local -a ids
    listed=$("${compose[@]}" ps --all --quiet)
    mapfile -t ids <<< "$listed"
    python3 isolation.py "$phase" "${ids[@]}"
}

preflight() {
    local running
    check_engine
    running=$("${compose[@]}" ps --status running --quiet)
    [[ -z $running ]] ||
        fail "Lab services are already running. Use verify or demo, or stop before preflight."
    "${compose[@]}" config --format json | python3 isolation.py model
    "${compose[@]}" create --yes --no-build --pull never
    container_checks stopped
    printf 'PASS preflight: three stopped lab containers, no published ports or host routes\n'
}

request() {
    "${compose[@]}" exec -T observer curl --noproxy '*' --fail --silent --show-error \
        --connect-timeout 2 --max-time 8 "http://$web_ip:8080/$1"
}

verify() {
    container_checks running
    local service result image body
    for service in web db observer; do
        "${compose[@]}" exec -T "$service" sh -ec '
            test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
            test "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 1
            awk '\''$2 == "00000000" { route = 1 } END { exit route ? 1 : 0 }'\'' /proc/net/route
        '
    done
    printf 'PASS no service has an IPv4 default route, IPv4 forwarding or IPv6 enabled\n'

    # The positive control shows that the database is live while the negative checks run.
    body=$(request items)
    python3 -c '
import json
import sys
expected = [{"id": 1, "label": "notebook"}, {"id": 2, "label": "pencil"}]
if json.load(sys.stdin) != expected:
    raise SystemExit("Unexpected HTTP response from /items")
' <<< "$body"
    printf '%s\nPASS Observer HTTP -> web -> database\n' "$body"

    # SO_DONTROUTE restricts these host probes to directly connected networks.
    python3 - "$web_ip" "$db_ip" <<'PY'
import socket
import sys

for host, port in zip(sys.argv[1:], (8080, 5432)):
    with socket.socket() as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
        client.settimeout(2)
        try:
            client.connect((host, port))
        except OSError as error:
            print(f"PASS host cannot connect directly to {host}:{port} ({error})")
        else:
            raise SystemExit(f"FAIL host connected directly to {host}:{port}")
PY

    # A short-lived control client is attached only to A.
    image=$(observer_image)
    "${docker_local[@]}" run --rm -i --pull never --network steve-vn-dmz \
        --dns 127.0.0.1 --cap-drop ALL --read-only --security-opt no-new-privileges \
        "$image" python3 - "$web_ip" "$db_ip" <<'PY'
import socket
import sys

web, database = sys.argv[1:]
with socket.create_connection((web, 8080), timeout=2):
    print("PASS DMZ-only control reaches web")
try:
    with socket.create_connection((database, 5432), timeout=2):
        raise SystemExit("FAIL DMZ-only control reached the database port")
except OSError as error:
    print(f"PASS DMZ-only control cannot reach the database port ({error})")
PY

    if result=$("${compose[@]}" exec -T -e PGSSLMODE=disable -e PGGSSENCMODE=disable \
        -e PGCONNECT_TIMEOUT=3 -e PGPASSWORD=vn-synthetic-reader observer \
        psql -Xw -h "$db_ip" -U vn_reader -d vn -c 'SELECT 1' 2>&1); then
        fail "Observer was unexpectedly authorised by PostgreSQL."
    fi
    [[ $result == *'pg_hba.conf rejects connection for host "172.28.232.30"'* ]] ||
        fail "Expected an explicit PostgreSQL refusal for the Observer. Output: $result"
    printf 'PASS Observer on B reaches PostgreSQL and is explicitly refused by pg_hba.conf\n'
}

observer_image() {
    local observer
    observer=$("${compose[@]}" ps --quiet observer)
    "${docker_local[@]}" inspect --format '{{.Image}}' "$observer"
}

start() {
    local attempt
    preflight
    trap '"${compose[@]}" stop >/dev/null || true' EXIT
    "${compose[@]}" start --wait --wait-timeout 60
    for attempt in {1..20}; do
        if request health >/dev/null 2>&1; then break; fi
        sleep 0.25
    done
    request health >/dev/null
    verify
    trap - EXIT
}

capture_cleanup() {
    if [[ -n ${capture_id:-} ]]; then
        "${docker_local[@]}" rm -f "$capture_id" >/dev/null || true
    fi
    if [[ -n ${capture_output:-} && ${capture_verified:-0} != 1 ]]; then
        rm -f -- "$capture_output"
    fi
}

demo() {
    container_checks running
    local web image ready=0 status attempt
    web=$("${compose[@]}" ps --quiet web)
    image=$(observer_image)
    umask 077
    mkdir -p captures
    capture_output=$(mktemp "$PWD/captures/vn-XXXXXXXX.pcap")
    trap capture_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    capture_id=$("${docker_local[@]}" run --detach --pull never \
        --network "container:$web" --cap-drop ALL --cap-add NET_RAW --cap-add SETGID \
        --security-opt no-new-privileges --memory 64m \
        "$image" tcpdump -Z root -nn -i any -p --immediate-mode -U -s 0 -c 256 \
        -w /tmp/vn.pcap 'ip and tcp and (port 8080 or port 5432)')
    for attempt in {1..30}; do
        if [[ $("${docker_local[@]}" logs "$capture_id" 2>&1) == *'listening on any'* ]]; then
            ready=1
            break
        fi
        sleep 0.2
    done
    (( ready )) || fail "Capture did not start. $("${docker_local[@]}" logs "$capture_id" 2>&1)"
    request items
    printf '\n'
    "${docker_local[@]}" stop --signal SIGINT --time 5 "$capture_id" >/dev/null
    status=$("${docker_local[@]}" inspect --format '{{.State.ExitCode}}' "$capture_id")
    [[ $status == 0 ]] || fail "Capture exited with code $status."
    # docker cp streams a tar archive when the destination is stdout.
    "${docker_local[@]}" cp "$capture_id:/tmp/vn.pcap" - | tar -xO > "$capture_output"
    "${compose[@]}" exec -T observer tcpdump -nn -A -r - < "$capture_output" |
        python3 -c '
import sys
packets = sys.stdin.buffer.read()
for payload in (b"GET /items HTTP/1.1", b"SELECT id, label FROM lab_items ORDER BY id"):
    if payload not in packets:
        raise SystemExit(f"Capture did not contain {payload!r}")
lines = packets.splitlines()
for port in (b".8080:", b".5432:"):
    if not any(port in row and b"Flags [S]" in row for row in lines):
        raise SystemExit(f"Capture did not contain the SYN to {port!r}")
'
    capture_verified=1
    printf 'PASS capture contains both TCP opens and the HTTP and SQL requests\n'
    sha256sum "$capture_output"
}

case "${1:-}" in
    prepare)
        check_engine
        "${compose[@]}" pull db
        "${compose[@]}" build --pull web
        "${docker_local[@]}" image inspect --format '{{index .RepoTags 0}} {{.Id}} {{json .RepoDigests}}' \
            steve-vn-tools:1 postgres:17-alpine
        ;;
    preflight) preflight ;;
    start) start ;;
    verify) verify ;;
    demo) demo ;;
    logs) "${compose[@]}" logs --tail 30 web db ;;
    stop) "${compose[@]}" down ;;
    *) fail "Usage: bash vn.sh {prepare|preflight|start|verify|demo|logs|stop}" ;;
esac
