#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mode=${1:-normal}
[[ $mode == normal || $mode == capture-duration-failure || $mode == checkpoint || $mode == recover || $mode == diagnostic || $mode == diagnostic-reject ]]
mkdir -p output
finish() {
    local rc=$?
    trap - EXIT
    printf '%s\n' "$rc" >output/guest-exit-code
    if (( rc != 0 )); then
        for file in output/{provision,startup,test,diagnostic,teardown}.log; do
            if [[ -s $file ]]; then
                printf '\n%s\n' "$file" >&2
                tail -n 8 "$file" >&2
            fi
        done
        printf 'Guest lifecycle exited %s; see guest logs\n' "$rc" >&2
    fi
    find output -type f ! -path output/SHA256SUMS -print0 |
        sort -z | xargs -0 sha256sum >output/SHA256SUMS
    sha256sum --quiet -c output/SHA256SUMS
    tar -czf "$HOME/subnetzero-guest-evidence.tar.gz" output
    exit "$rc"
}
trap finish EXIT
sha256sum --quiet -c SHA256SUMS
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]]
{
    cat /etc/os-release
    uname -a
} >output/guest-platform.txt

d=(sudo -n docker --host unix:///var/run/docker.sock)
project=label=com.docker.compose.project=steve-vn
assert_down() {
    local containers networks bridge
    containers=$("${d[@]}" ps -aq --filter "$project") || return
    networks=$("${d[@]}" network ls -q --filter "$project") || return
    [[ -z "$containers" && -z "$networks" ]] || return 1
    for bridge in br-vn-dmz br-vn-db; do
        if ip link show dev "$bridge" >/dev/null 2>&1; then return 1; fi
    done
}
teardown() {
    if bash ./down.sh >output/teardown.log 2>&1 && assert_down; then
        printf '%s\n' 'PASS: guest lab containers, networks and bridges removed' >>output/teardown.log
    else
        printf '%s\n' 'FAIL: guest lab teardown not verified' >>output/teardown.log
        return 1
    fi
}

if [[ $mode == recover ]]; then
    grep -Fxq 'PASS: guest ready before stall' output/checkpoint.txt
    teardown
    printf '%s\n' 'GUEST INTERRUPTION CLEANUP VERIFIED' >output/result.txt
    exit 0
fi

{
    sudo -n apt-get update
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove ca-certificates curl
    sudo -n install -m 0755 -d /etc/apt/keyrings
    sudo -n curl -fsSL --connect-timeout 15 --max-time 90 \
        https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    sudo -n chmod a+r /etc/apt/keyrings/docker.asc
    sudo -n tee /etc/apt/sources.list.d/docker.sources >/dev/null <<APT
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
APT
    sudo -n apt-get update
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove \
        docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    sudo -n systemctl start docker
    sudo -n docker --host unix:///var/run/docker.sock version
    sudo -n docker --host unix:///var/run/docker.sock compose version
} >output/provision.log 2>&1


assert_down
if [[ $mode == diagnostic || $mode == diagnostic-reject ]]; then
    options=()
    if [[ $mode == diagnostic-reject ]]; then options+=(--reject-neighbour-citation); fi
    rc=0
    python3 -B diagnostic-kit/workload.py output/diagnostic "${options[@]}" >output/diagnostic.log 2>&1 || rc=$?
    teardown
    if [[ $mode == diagnostic && $rc == 0 ]]; then
        printf '%s\n' 'GUEST DIAGNOSTIC PASS' >output/result.txt
        exit 0
    fi
    if [[ $mode == diagnostic-reject && $rc != 0 ]] &&
       grep -Fq 'scored 11/12; first failed evidence check: case-01' output/diagnostic.log; then
        printf '%s\n' 'GUEST DIAGNOSTIC REJECTION VERIFIED' >output/result.txt
        exit 3
    fi
    printf 'FAIL: unexpected diagnostic status %s\n' "$rc" >&2
    exit 1
fi
status=0
bash ./up.sh >output/startup.log 2>&1 || status=$?
startup_status=$status
if [[ $mode == checkpoint && $startup_status == 0 ]]; then
    printf '%s\n' 'PASS: guest ready before stall' >output/checkpoint.txt
    exit 0
fi
test_status=0
if (( status == 0 )); then
    if [[ $mode == capture-duration-failure ]]; then
        printf '%s\n' 'CAPTURE_DURATION=0' 'CAPTURE_MAX_PACKETS=512' >output/fault.env
        SUBNETZERO_CAPTURE_ENV=output/fault.env bash ./test.sh >output/test.log 2>&1 || test_status=$?
    else
        bash ./test.sh >output/test.log 2>&1 || test_status=$?
    fi
    status=$test_status
fi
teardown_verified=0
if teardown; then
    teardown_verified=1
else
    status=1
fi
if [[ $mode == capture-duration-failure ]]; then
    shopt -s nullglob
    logs=(output/run.*/capture.log)
    if (( startup_status == 0 && test_status != 0 && teardown_verified == 1 && ${#logs[@]} == 1 )) &&
       grep -Eq '(^|[[:space:]])CAPTURE_DURATION must be between 5 and 120$' "${logs[0]}"; then
        printf '%s\n' 'GUEST EXPECTED CAPTURE FAILURE VERIFIED' >output/result.txt
        exit 3
    fi
    printf '%s\n' 'FAIL: expected capture-duration failure and teardown were not verified' >&2
    exit 1
fi
if (( status == 0 )); then
    shopt -s nullglob
    captures=(output/run.*/capture.pcap)
    [[ "${#captures[@]}" -eq 1 && -s "${captures[0]}" ]]
    sha256sum "${captures[0]}" >output/capture-after-teardown.sha256
    printf '%s\n' 'GUEST HEADLESS LIFECYCLE PASS' >output/result.txt
fi
exit "$status"
