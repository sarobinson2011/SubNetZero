#!/usr/bin/env python3
"""Compare HTTP-only triage with packet and log evidence from SubNetZero."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile

CAPTURE_HASHES = {
    "outage": "8f714d9fcb6c1f8bc8557aab88fa4e58c68a3200671ca8dbd448244e168c2138",
    "denial": "65ae9ef67a0964f38a362ccf7f32c9ae02dea972b3aa489e01ae9924b08e8e30",
}
WEB_HTTP = ("172.28.231.10", 8080)
WEB_DB_ADDRESS = "172.28.232.10"
DATABASE = ("172.28.232.20", 5432)
QUERY = b"SELECT id, label FROM lab_items ORDER BY id"
REJECTION = b'pg_hba.conf rejects connection for host "172.28.232.10"'
FILES = ("requests.json", "run.log", "services.log")
SEED = 261210


@dataclass(frozen=True)
class Packet:
    time: float
    source: tuple
    destination: tuple
    flags: int
    payload: bytes


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tcp_packet(frame, stamp):
    # Linux cooked v2 has a 20-byte header with the protocol in its first two bytes.
    if len(frame) < 20 or frame[:2] != b"\x08\x00":
        return None
    ip = frame[20:]
    require(len(ip) >= 20, "Truncated IPv4 header")
    if ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    header_length = (ip[0] & 15) * 4
    total_length = int.from_bytes(ip[2:4], "big")
    fragment = int.from_bytes(ip[6:8], "big") & 0x3fff
    require(not fragment, "Fragmented IPv4 is outside this capture fixture")
    require(20 <= header_length <= total_length <= len(ip), "Invalid IPv4 length")
    tcp = ip[header_length:total_length]
    require(len(tcp) >= 20, "Truncated TCP header")
    payload_start = (tcp[12] >> 4) * 4
    require(20 <= payload_start <= len(tcp), "Invalid TCP header size")
    source_port, destination_port = struct.unpack_from("!HH", tcp)
    return Packet(
        stamp, (str(ipaddress.IPv4Address(ip[12:16])), source_port),
        (str(ipaddress.IPv4Address(ip[16:20])), destination_port), tcp[13], tcp[payload_start:],
    )


def read_capture(path):
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 10**6),
        b"\xa1\xb2\xc3\xd4": (">", 10**6),
        b"\x4d\x3c\xb2\xa1": ("<", 10**9),
        b"\xa1\xb2\x3c\x4d": (">", 10**9),
    }
    packets = []
    with path.open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] in formats, "Expected a classic PCAP file")
        endian, precision = formats[header[:4]]
        link_type = struct.unpack_from(f"{endian}I", header, 20)[0] & 0xffff
        require(link_type == 276, f"Expected Linux cooked v2, got link type {link_type}")
        while record := stream.read(16):
            require(len(record) == 16, "Truncated PCAP record header")
            seconds, fraction, size, original = struct.unpack(f"{endian}IIII", record)
            require(size == original and fraction < precision and size <= 262144,
                    "Invalid or truncated PCAP record")
            frame = stream.read(size)
            require(len(frame) == size, "Truncated PCAP record data")
            packet = tcp_packet(frame, seconds + fraction / precision)
            if packet is not None:
                packets.append(packet)
    return packets


def pg_rejection(payload):
    if len(payload) < 6 or not payload.startswith(b"E"):
        return None
    end = 1 + int.from_bytes(payload[1:5], "big")
    if not (6 <= end <= len(payload)) or not payload[:end].endswith(b"\x00\x00"):
        return None
    fields = dict((field[:1], field[1:]) for field in payload[5:end - 1].split(b"\x00") if field)
    sqlstate = fields.get(b"C", b"")
    if fields.get(b"S") == b"FATAL" and REJECTION in fields.get(b"M", b""):
        require(re.fullmatch(rb"[A-Z0-9]{5}", sqlstate), "PostgreSQL error is missing its SQLSTATE")
        return sqlstate.decode("ascii")
    return None


def database_evidence(packets):
    flows = {}
    for packet in packets:
        if packet.destination == DATABASE and packet.source[0] == WEB_DB_ADDRESS:
            flows.setdefault(packet.source, []).append(packet)
        elif packet.source == DATABASE and packet.destination[0] == WEB_DB_ADDRESS:
            flows.setdefault(packet.destination, []).append(packet)
    query_on_wire = False
    rejection_sqlstate = None
    for client, flow in flows.items():
        query_on_wire |= any(packet.source == client and QUERY in packet.payload for packet in flow)
        for index, packet in enumerate(flow):
            handshake = [(p.source, p.flags & 0x17) for p in flow[index:index + 3]]
            if packet.source == client and handshake == [(client, 2), (DATABASE, 18), (client, 16)]:
                errors = [pg_rejection(p.payload) for p in flow[index + 3:] if p.source == DATABASE]
                rejection_sqlstate = next((code for code in errors if code), rejection_sqlstate)
                break
    return query_on_wire, rejection_sqlstate


def wire_window(packets, item):
    return [p for p in packets if item["started"] <= p.time <= item["ended"]]


def verify_status(frames, status):
    return any(
        packet.source == WEB_HTTP and re.search(rb"HTTP/1\.[01] " + str(status).encode() + rb"\b", packet.payload)
        for packet in frames
    )


def stopped_at_request(run_log, request):
    postgres_events = []
    for line in run_log.splitlines():
        for message, stopped in (("PostgreSQL stopped", True), ("PostgreSQL healthy after restart", False)):
            if line.endswith(" " + message):
                timestamp = datetime.strptime(line.split()[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                postgres_events.append((timestamp.timestamp(), stopped))
    past = [stopped for timestamp, stopped in postgres_events if timestamp <= request["started"]]
    return bool(past and past[-1])


def load_history(root, name):
    capture = root / f"{name}.pcap"
    manifest = dict(
        (filename, checksum)
        for checksum, filename in (line.split("  ", 1) for line in (root / "SHA256SUMS").read_text().splitlines())
    )
    for filename in (*FILES, capture.name):
        require(digest(root / filename) == manifest.get(filename), f"Evidence checksum failed: {root / filename}")
    require(manifest[capture.name] == CAPTURE_HASHES[name], f"{name} capture differs from the accepted run")
    requests = json.loads((root / "requests.json").read_text())
    return requests, read_capture(capture), (root / "run.log").read_text(), (root / "services.log").read_bytes()


def phase_card(history, phase):
    requests, packets, run_log, services = history
    chosen = {item["path"]: item for item in requests if item["phase"] == phase}
    require(len([item for item in requests if item["phase"] == phase]) == 2
            and set(chosen) == {"health", "items"}, f"Missing or duplicate requests during {phase}")
    statuses = {path: item["status"] for path, item in chosen.items()}
    for path, item in chosen.items():
        require(verify_status(wire_window(packets, item), statuses[path]), f"Wire status mismatch for {phase} /{path}")

    frames = wire_window(packets, chosen["items"])
    query, sqlstate = database_evidence(frames)
    return {
        "http": statuses,
        "database": {
            "seeded_query_on_wire": query,
            "web_source_rejection_sqlstate": sqlstate,
            "web_source_rejection_logged": sqlstate is not None and any(
                b"FATAL" in line and REJECTION in line for line in services.splitlines()
            ),
            "postgresql_stop_still_in_effect": stopped_at_request(run_log, chosen["items"]),
        },
    }


def classify(card):
    http = card["http"]
    if http["health"] != 200:
        return "insufficient evidence"
    database = card.get("database")
    if database is None:
        return "insufficient evidence"
    query = database["seeded_query_on_wire"]
    rejection = database["web_source_rejection_sqlstate"]
    logged = database["web_source_rejection_logged"]
    stopped = database["postgresql_stop_still_in_effect"]
    if http["items"] == 200 and query and not (rejection or stopped):
        return "healthy"
    if http["items"] == 503 and not query:
        if rejection and logged and not stopped:
            return "policy denial"
        if stopped and not (rejection or logged):
            return "database stopped"
    return "insufficient evidence"


def score(outage, denial, destination):
    outage_history = load_history(outage, "outage")
    denial_history = load_history(denial, "denial")
    outage_card = phase_card(outage_history, "outage")
    denial_card = phase_card(denial_history, "denial")
    require(outage_card["http"] == denial_card["http"] == {"health": 200, "items": 503},
            "The two fault cases do not have the same HTTP symptom")
    cases = [
        ("outage, HTTP only", {"http": outage_card["http"]}, "insufficient evidence"),
        ("denial, HTTP only", {"http": denial_card["http"]}, "insufficient evidence"),
        ("outage with packet and log evidence", outage_card, "database stopped"),
        ("denial with packet and log evidence", denial_card, "policy denial"),
        ("outage recovery control", phase_card(outage_history, "recovery"), "healthy"),
        ("denial recovery control", phase_card(denial_history, "recovery"), "healthy"),
    ]
    # The classifier gets only the shuffled evidence objects over stdin.
    random.Random(SEED).shuffle(cases)
    cards = [card for _, card, _ in cases]
    answers = subprocess.run(
        (sys.executable, str(Path(__file__).resolve()), "classify"),
        input=json.dumps(cards), stdout=subprocess.PIPE, text=True, check=True,
    )
    predicted = json.loads(answers.stdout)
    require(len(predicted) == len(cases), "Wrong number of classifier decisions")
    results = [
        {"card": index, "source": label, "expected": expected, "decision": decision}
        for index, ((label, _, expected), decision) in enumerate(zip(cases, predicted), 1)
    ]
    report = {
        "capture_sha256": CAPTURE_HASHES,
        "histories": 2,
        "cards": len(cases),
        "shuffle_seed": SEED,
        "results": results,
    }
    destination.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(prefix="subnetzero-triage-", dir=destination))
    (evidence / "cards.json").write_text(json.dumps(cards, indent=2) + "\n")
    (evidence / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (evidence / "SHA256SUMS").write_text("".join(
        f"{digest(evidence / name)}  {name}\n" for name in ("cards.json", "results.json")
    ))
    print(f"Evidence: {evidence}")
    for row in sorted(results, key=lambda row: row["source"]):
        outcome = "PASS" if row["expected"] == row["decision"] else "FAIL"
        print(f"{outcome} {row['source']}: {row['decision']}")
    require(all(row["expected"] == row["decision"] for row in results), "One or more triage decisions failed")
    print("TRIAGE SLICE PASS · 6 cards from 2 accepted histories")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="verify both accepted captures and score the cards")
    run.add_argument("outage", type=Path)
    run.add_argument("denial", type=Path)
    commands.add_parser("classify", help="classify a JSON array of evidence cards from stdin")
    args = parser.parse_args()
    try:
        if args.command == "classify":
            print(json.dumps([classify(card) for card in json.load(sys.stdin)]))
        else:
            outage, denial = args.outage.resolve(), args.denial.resolve()
            score(outage, denial, denial.parent)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"FAIL: {error}") from None


if __name__ == "__main__":
    main()
