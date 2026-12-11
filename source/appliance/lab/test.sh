(
  set -euo pipefail
  unset DOCKER_CONTEXT COMPOSE_PROFILES
  d=(sudo -n docker --host unix:///var/run/docker.sock)
  dc=("${d[@]}" compose -p steve-vn -f docker-compose.yml)
  c=("${dc[@]}" --env-file /dev/null)
  mkdir -p ./output
  out=$(mktemp -d ./output/run.XXXXXXXX)
  cap=
  finish() {
    local rc=$?
    trap - EXIT
    if [[ -n "$cap" ]]; then
      "${d[@]}" stop -t 7 "$cap" >/dev/null 2>&1 || true
      "${d[@]}" logs --timestamps "$cap" >"$out/capture.log" 2>&1 || rc=1
      if [[ ! -s "$out/capture.pcap" ]]; then
        "${d[@]}" cp "$cap:/tmp/canvas.pcap" - 2>/dev/null |
          tar -xO >"$out/capture.partial.pcap" || true
      fi
      "${d[@]}" rm -f "$cap" >/dev/null || rc=1
    fi
    "${c[@]}" logs --no-color --timestamps web db observer >"$out/services.log" 2>&1 || rc=1
    "${c[@]}" ps --all --format json >"$out/status.jsonl" || rc=1
    printf 'Evidence: %s\n' "$out"
    exit "$rc"
  }
  trap finish EXIT
  cap=$("${dc[@]}" --env-file "${SUBNETZERO_CAPTURE_ENV:-.env.example}" \
    run -d -T --no-deps --pull never blue-capture)
  for _ in {1..40}; do
    if "${d[@]}" logs "$cap" 2>&1 | grep -- 'listening on any' >/dev/null; then
      ready=1
      break
    fi
    sleep 0.2
  done
  [[ ${ready:-0} == 1 && $("${d[@]}" inspect -f '{{.State.Running}}' "$cap") == true ]] ||
    { echo 'Capture did not become ready' >&2; exit 1; }
  "${c[@]}" exec -T observer curl --noproxy '*' -fsS --max-time 8 \
    http://172.28.231.10:8080/items >"$out/http.json"
  [[ $(timeout 130 "${d[@]}" wait "$cap") == 0 ]]
  "${d[@]}" cp "$cap:/tmp/canvas.pcap" - | tar -xO >"$out/capture.pcap"
  "${c[@]}" exec -T observer tcpdump -nn -A -r - \
    <"$out/capture.pcap" >"$out/packets.txt" 2>"$out/decode.log"
  grep -Fq 'GET /items HTTP/1.1' "$out/packets.txt"
  grep -Fq 'SELECT id, label FROM lab_items ORDER BY id' "$out/packets.txt"
)
