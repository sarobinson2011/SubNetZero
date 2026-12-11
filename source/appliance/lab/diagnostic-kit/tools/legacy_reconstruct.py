#!/usr/bin/env python3
"""Regenerate blinded case summaries directly from captures and service logs."""

import argparse
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address
import json
import math
from pathlib import Path
import re
import struct
import sys


WEB = ("172.28.231.10", 8080)
CLIENT_DB = "172.28.232.10"
DATABASE = ("172.28.232.20", 5432)
SEED_QUERY = b"SELECT id, label FROM lab_items ORDER BY id"
READY = "database system is ready to accept connections"
SHUTDOWN = "database system is shut down"
DATABASE_ERRORS = (
    'pg_hba.conf rejects connection for host "172.28.232.10"',
    "canceling statement due to statement timeout",
    "cancelling statement due to statement timeout",
)
PCAP_FORMATS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
}


@dataclass(frozen=True)
class Segment:
    number: int
    stamp: float
    source: tuple
    target: tuple
    sequence: int
    acknowledgement: int
    flags: int
    data: bytes


def check(valid, problem):
    if not valid:
        raise ValueError(problem)


def network_segment(frame, number, stamp, endpoints):
    check(len(frame) >= 20, f"Short SLL2 header at packet {number}")
    if frame[:2] != b"\x08\x00":
        return None
    ip = memoryview(frame)[20:]
    check(len(ip) >= 20 and ip[0] >> 4 == 4, f"Malformed IPv4 packet {number}")
    if ip[9] != 6:
        return None
    header = (ip[0] & 0x0F) * 4
    total = struct.unpack_from("!H", ip, 2)[0]
    fragment = struct.unpack_from("!H", ip, 6)[0] & 0x3FFF
    check(20 <= header <= total - 20 and total <= len(ip) and not fragment,
          f"Unsupported TCP/IP layout at packet {number}")
    tcp = ip[header:total]
    source_port, target_port, sequence, acknowledgement = struct.unpack_from("!HHII", tcp)
    source = (str(IPv4Address(ip[12:16].tobytes())), source_port)
    target = (str(IPv4Address(ip[16:20].tobytes())), target_port)
    if source not in endpoints and target not in endpoints:
        return None
    offset = (tcp[12] >> 4) * 4
    check(20 <= offset <= len(tcp), f"Invalid TCP data offset at packet {number}")
    return Segment(number, stamp, source, target, sequence, acknowledgement, tcp[13], tcp[offset:].tobytes())


def load_capture(path, endpoints):
    segments = []
    with path.open("rb") as capture:
        header = capture.read(24)
        check(len(header) == 24 and header[:4] in PCAP_FORMATS, "Expected classic PCAP")
        endian, precision = PCAP_FORMATS[header[:4]]
        major, minor, _, _, snaplen, network = struct.unpack(f"{endian}HHIIII", header[4:])
        check((major, minor) == (2, 4) and network & 0xFFFF == 276,
              "Expected PCAP 2.4 with Linux cooked v2 (SLL2)")
        number = 0
        while record := capture.read(16):
            number += 1
            check(len(record) == 16, f"Truncated record header at packet {number}")
            seconds, fraction, captured, original = struct.unpack(f"{endian}IIII", record)
            check(fraction < precision and captured == original and 0 < captured <= min(snaplen, 262144),
                  f"Invalid or truncated record at packet {number}")
            frame = capture.read(captured)
            check(len(frame) == captured, f"Short record data at packet {number}")
            segment = network_segment(frame, number, seconds + fraction / precision, endpoints)
            if segment is not None:
                segments.append(segment)
    return segments


def sequence_offset(sequence, initial):
    return (sequence - initial + (1 << 31)) % (1 << 32) - (1 << 31)


def payload_runs(segments):
    """Yield contiguous directional bytes and their first-seen packet spans."""
    payload = [segment for segment in segments if segment.data]
    if not payload:
        return
    initial = payload[0].sequence
    ordered = sorted(payload, key=lambda segment: (sequence_offset(segment.sequence, initial), segment.number))
    start = sequence_offset(ordered[0].sequence, initial)
    contents = bytearray()
    spans = []
    for segment in ordered:
        offset = sequence_offset(segment.sequence, initial) - start
        if offset > len(contents):
            yield bytes(contents), spans
            start += offset
            contents = bytearray()
            spans = []
            offset = 0
        unwritten = max(0, len(contents) - offset)
        if unwritten < len(segment.data):
            first = len(contents)
            contents.extend(segment.data[unwritten:])
            spans.append((first, len(contents), segment.number))
    yield bytes(contents), spans


def packet_at(spans, offset):
    return next(number for start, end, number in spans if start <= offset < end)


def request_window(segments, observation):
    return [segment for segment in segments if observation["started"] <= segment.stamp <= observation["ended"]]


def find_http_response(segments, observation):
    window = request_window(segments, observation)
    path = observation["path"].encode("ascii")
    expected_request = re.compile(rb"\AGET /" + path + rb" HTTP/1\.[01]\r\n")
    expected_status = re.compile(rb"\AHTTP/1\.[01] ([0-9]{3})\b")
    sources = {segment.source for segment in window if segment.target == WEB}
    matches = []
    for client in sources:
        upstream = [segment for segment in window if segment.source == client and segment.target == WEB]
        if not any(expected_request.search(data) for data, _ in payload_runs(upstream)):
            continue
        downstream = [segment for segment in window if segment.source == WEB and segment.target == client]
        for data, spans in payload_runs(downstream):
            response = expected_status.search(data)
            if response:
                check(int(response[1]) == observation["status"], f"HTTP status disagrees for /{observation['path']}")
                matches.append(packet_at(spans, response.start()))
    check(len(matches) == 1, f"Expected one matching wire response for /{observation['path']}")
    return matches[0]


def established(flow, client):
    for syn in flow:
        if syn.source != client or syn.flags & 0x17 != 0x02:
            continue
        next_client = (syn.sequence + 1) % (1 << 32)
        for synack in flow:
            if (synack.number <= syn.number or synack.source != DATABASE or synack.flags & 0x17 != 0x12
                    or synack.acknowledgement != next_client):
                continue
            next_server = (synack.sequence + 1) % (1 << 32)
            if any(segment.number > synack.number and segment.source == client and segment.flags & 0x17 == 0x10
                   and segment.sequence == next_client and segment.acknowledgement == next_server for segment in flow):
                return True
    return False


def query_packets(segments):
    # The web fixture uses psql's simple Query message, including a trailing NUL.
    message = b"Q" + struct.pack("!I", 5 + len(SEED_QUERY)) + SEED_QUERY + b"\x00"
    for data, spans in payload_runs(segments):
        offset = data.find(message)
        if offset >= 0:
            yield packet_at(spans, offset)


def postgres_errors(segments):
    for data, spans in payload_runs(segments):
        offset = 0
        while len(data) - offset >= 5:
            kind, length = struct.unpack_from("!cI", data, offset)
            boundary = offset + 1 + length
            if length < 4 or boundary > len(data):
                break
            if kind == b"E":
                body = data[offset + 5:boundary]
                check(body.endswith(b"\x00\x00"), "Malformed PostgreSQL error fields")
                fields = {part[:1]: part[1:] for part in body.split(b"\x00") if part}
                code, message = fields.get(b"C", b""), fields.get(b"M", b"")
                check(re.fullmatch(rb"[A-Z0-9]{5}", code) and message, "PostgreSQL error lacks SQLSTATE or message")
                yield {"sqlstate": code.decode("ascii"), "message": message.decode("utf-8", errors="replace"),
                       "packet": packet_at(spans, offset)}
            offset = boundary


def database_facts(window, http_packet):
    clients = {segment.source for segment in window
               if segment.source[0] == CLIENT_DB and segment.target == DATABASE}
    active, queries, errors = False, [], []
    for client in sorted(clients):
        upstream = [segment for segment in window if segment.source == client and segment.target == DATABASE]
        downstream = [segment for segment in window if segment.source == DATABASE and segment.target == client]
        flow = sorted(upstream + downstream, key=lambda segment: segment.number)
        if established(flow, client):
            active = True
            queries.extend(query_packets(upstream))
            errors.extend(postgres_errors(downstream))
    return {"http_items_packet": http_packet, "database_tcp_open": active,
            "seeded_query_on_wire": bool(queries), "sql_packet": min(queries, default=None),
            "postgres_errors": sorted(errors, key=lambda error: error["packet"])}


def timestamped(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        prefix = line.split(" ", 1)[0]
        if not prefix:
            continue
        try:
            value = datetime.fromisoformat(prefix)
        except ValueError:
            continue
        if value.tzinfo is not None:
            yield value.timestamp(), line


def relevant_logs(db, web, observation, bounds):
    if bounds is None:
        # The bootstrap server can report both ready and shut down. The final
        # readiness event before the request closes that startup history.
        readiness = [stamp for stamp, line in db if stamp <= observation["started"] and READY in line]
        check(readiness, "Cannot infer the run window without a database readiness event")
        since, until = max(readiness), observation["ended"] + 1
    else:
        since, until = bounds
    rows = []
    for stamp, line in db:
        if not since <= stamp <= until:
            continue
        if (((SHUTDOWN in line or READY in line) and since < stamp <= observation["started"])
                or (observation["started"] <= stamp and any(signal in line for signal in DATABASE_ERRORS))):
            rows.append((stamp, {"source": "postgresql", "line": line}))
    for stamp, line in web:
        if since <= stamp <= until and stamp >= observation["started"] and '" 503 ' in line:
            rows.append((stamp, {"source": "web", "line": line}))
    return [row for _, row in sorted(rows, key=lambda entry: entry[0])]


def safe_file(root, *parts):
    path = root.joinpath(*parts)
    check(path.resolve() == path and path.is_file(),
          f"Expected regular evidence file under root: {'/'.join(parts)}")
    return path


def read_observations(path):
    observations = json.loads(path.read_text(encoding="utf-8"))
    check(isinstance(observations, list) and len(observations) == 2, "Expected two request observations")
    for expected, observation in zip(("health", "items"), observations):
        check(isinstance(observation, dict) and observation["path"] == expected
              and type(observation["status"]) is int and observation["status"] in (200, 503)
              and all(type(observation[key]) in (int, float) and math.isfinite(observation[key])
                      for key in ("started", "ended"))
              and observation["started"] <= observation["ended"],
              f"Invalid /{expected} request observation")
    check(observations[0]["ended"] <= observations[1]["started"], "Request observations overlap")
    return observations


def reconstruct_case(root, identifier):
    marker = json.loads(safe_file(root, "public", identifier, "public.json").read_text(encoding="utf-8"))
    check(isinstance(marker, dict) and "database" in marker and "logs" in marker, "Missing redaction marker")
    redacted = marker["database"] is None
    if redacted:
        check(marker["logs"] == [], "Redacted case contains service logs")
    requests = read_observations(safe_file(root, "private", identifier, "requests.json"))
    capture = safe_file(root, "private", identifier, "case.pcap")
    segments = load_capture(capture, {WEB} if redacted else {WEB, DATABASE})
    find_http_response(segments, requests[0])
    response = find_http_response(segments, requests[1])
    result = {"http": {item["path"]: item["status"] for item in requests}, "database": None, "logs": []}
    if redacted:
        return result

    result["database"] = database_facts(request_window(segments, requests[1]), response)
    bounds = None
    if (root / "private" / identifier / "window.json").exists():
        metadata = json.loads(safe_file(root, "private", identifier, "window.json").read_text(encoding="utf-8"))
        start, end = metadata["log_started"], metadata["log_ended"]
        check(all(type(value) in (int, float) and math.isfinite(value) for value in (start, end))
              and start <= requests[0]["started"] <= requests[1]["ended"] <= end, "Invalid captured log bounds")
        bounds = start, end
    db = list(timestamped(safe_file(root, "private", identifier, "postgresql.log")))
    web = list(timestamped(safe_file(root, "private", identifier, "web.log")))
    result["logs"] = relevant_logs(db, web, requests[1], bounds)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    output = args.output.resolve()
    try:
        check(evidence != output and evidence not in output.parents,
              "Reconstructed public summaries must be outside the original evidence")
        results = {}
        for index in range(1, 9):
            identifier = f"case-{index:02}"
            try:
                results[identifier] = reconstruct_case(evidence, identifier)
            except (OSError, ValueError, TypeError, KeyError) as error:
                raise ValueError(f"{identifier}: {error}") from None
        output.mkdir(parents=True, exist_ok=True)
        check(not any((output / identifier).exists() or (output / identifier).is_symlink() for identifier in results),
              "Output already contains a numbered case")
        for identifier, summary in results.items():
            target = output / identifier
            target.mkdir()
            (target / "public.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"Reconstruction failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
