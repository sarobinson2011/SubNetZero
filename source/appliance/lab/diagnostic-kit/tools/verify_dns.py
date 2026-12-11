#!/usr/bin/env python3
"""Verify the SubNetZero DNS recovery exercise from a Linux SLL2 capture."""

import argparse
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
import json
import math
from pathlib import Path
import re
import struct
import sys


DNS = ("127.0.0.1", 1053)
NAME = "database.subnetzero.test."
WEB = ("172.28.231.10", 8080)
DB = ("172.28.232.20", 5432)
DB_CLIENT = "172.28.232.10"
QUERY_TEXT = b"SELECT id, label FROM lab_items ORDER BY id"
QUERY_MESSAGE = b"Q" + struct.pack("!I", len(QUERY_TEXT) + 5) + QUERY_TEXT + b"\0"
SEED_ITEMS = [{"id": 1, "label": "notebook"}, {"id": 2, "label": "pencil"}]
INSUFFICIENT = "insufficient evidence"
PCAP_FORMAT = {
    b"\xa1\xb2\xc3\xd4": (">", 10**6),
    b"\xd4\xc3\xb2\xa1": ("<", 10**6),
    b"\xa1\xb2\x3c\x4d": (">", 10**9),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9),
}


@dataclass(frozen=True)
class Packet:
    number: int
    timestamp: float
    protocol: int
    source: tuple
    destination: tuple
    payload: bytes
    flags: int = 0
    sequence: int = 0
    acknowledgement: int = 0


@dataclass(frozen=True)
class Message:
    identifier: int
    response: bool
    rcode: int
    question: tuple
    answers: tuple


@dataclass(frozen=True)
class Transaction:
    query: Packet
    reply: Packet
    message: Message


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unpack_network(frame, number, timestamp):
    require(len(frame) >= 20, f"Short SLL2 header at packet {number}")
    if frame[:2] != b"\x08\x00":
        return None
    ip = frame[20:]
    require(len(ip) >= 20 and ip[0] >> 4 == 4, f"Invalid IPv4 header at packet {number}")
    protocol = ip[9]
    if protocol not in (6, 17):
        return None
    start = (ip[0] & 15) * 4
    total = struct.unpack_from("!H", ip, 2)[0]
    fragments = struct.unpack_from("!H", ip, 6)[0] & 0x3FFF
    require(not fragments and 20 <= start <= total <= len(ip), f"Invalid IPv4 size at packet {number}")
    transport = ip[start:total]
    require(len(transport) >= (20 if protocol == 6 else 8), f"Short transport header at packet {number}")
    sport, dport = struct.unpack_from("!HH", transport)
    source = (str(IPv4Address(ip[12:16])), sport)
    destination = (str(IPv4Address(ip[16:20])), dport)
    if protocol == 17:
        length = struct.unpack_from("!H", transport, 4)[0]
        require(8 <= length <= len(transport), f"Invalid UDP length at packet {number}")
        return Packet(number, timestamp, protocol, source, destination, transport[8:length])
    offset = (transport[12] >> 4) * 4
    require(20 <= offset <= len(transport), f"Invalid TCP header size at packet {number}")
    sequence, acknowledgement = struct.unpack_from("!II", transport, 4)
    return Packet(number, timestamp, protocol, source, destination, transport[offset:],
                  transport[13], sequence, acknowledgement)


def decode_pcap(path):
    packets = []
    with path.open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] in PCAP_FORMAT, "Expected classic PCAP")
        endian, units = PCAP_FORMAT[header[:4]]
        major, minor, _, _, limit, link = struct.unpack_from(f"{endian}HHIIII", header, 4)
        require((major, minor, link & 0xFFFF) == (2, 4, 276), "Expected Linux SLL2 PCAP 2.4")
        number = 0
        while entry := stream.read(16):
            number += 1
            require(len(entry) == 16, f"Short capture header at packet {number}")
            seconds, fraction, captured, original = struct.unpack(f"{endian}IIII", entry)
            require(0 < captured == original <= min(limit, 262144) and fraction < units,
                    f"Invalid or truncated capture record {number}")
            frame = stream.read(captured)
            require(len(frame) == captured, f"Short capture data at packet {number}")
            packet = unpack_network(frame, number, seconds + fraction / units)
            if packet is not None:
                packets.append(packet)
    return packets


def dns_name(payload, start):
    labels = []
    offset = start
    end = None
    expanded = 1
    while True:
        require(offset < len(payload), "Truncated DNS name")
        size = payload[offset]
        if size == 0:
            return ".".join(labels) + ".", offset + 1 if end is None else end
        if size & 0xC0 == 0xC0:
            require(offset + 1 < len(payload), "Truncated DNS compression pointer")
            pointer = ((size & 0x3F) << 8) | payload[offset + 1]
            require(12 <= pointer < offset, "Invalid DNS compression pointer")
            if end is None:
                end = offset + 2
            offset = pointer
            continue
        expanded += size + 1
        require(0 < size < 64 and offset + 1 + size <= len(payload) and expanded <= 255, "Invalid DNS label")
        raw = payload[offset + 1:offset + 1 + size]
        require(all(0x21 <= byte <= 0x7E and byte != ord(".") for byte in raw), "Unexpected DNS label octets")
        labels.append(raw.decode("ascii").casefold())
        offset += size + 1


def dns_message(payload):
    require(len(payload) >= 12, "Short DNS message")
    identifier, flags, questions, answers, authority, additional = struct.unpack_from("!6H", payload)
    require(flags & 0x7A00 == 0 and questions == 1, "Unsupported DNS opcode, truncation, or question count")
    owner, offset = dns_name(payload, 12)
    require(offset + 4 <= len(payload), "Truncated DNS question")
    kind, dns_class = struct.unpack_from("!HH", payload, offset)
    offset += 4
    records = []
    for index in range(answers + authority + additional):
        address_owner, offset = dns_name(payload, offset)
        require(offset + 10 <= len(payload), "Truncated DNS answer header")
        record_type, record_class, _, length = struct.unpack_from("!HHIH", payload, offset)
        offset += 10
        require(offset + length <= len(payload), "Truncated DNS record body")
        if index < answers:
            records.append((address_owner, record_type, record_class, payload[offset:offset + length]))
        offset += length
    require(offset == len(payload), "Trailing data after DNS records")
    return Message(identifier, bool(flags & 0x8000), flags & 15, (owner, kind, dns_class), tuple(records))


def in_window(packets, observation):
    return [packet for packet in packets if observation["started"] <= packet.timestamp <= observation["ended"]]


def dns_transactions(packets):
    outstanding = {}
    matches = []
    for packet in packets:
        if (packet.protocol != 17 or packet.source[0] != DNS[0] or packet.destination[0] != DNS[0]
                or DNS not in (packet.source, packet.destination)):
            continue
        try:
            message = dns_message(packet.payload)
        except ValueError as error:
            raise ValueError(f"DNS packet {packet.number}: {error}") from None
        if message.question != (NAME, 1, 1):
            continue
        if packet.destination == DNS and not message.response and message.rcode == 0 and not message.answers:
            outstanding[(packet.source, packet.destination, message.identifier)] = packet
        elif packet.source == DNS and message.response:
            query = outstanding.get((packet.destination, packet.source, message.identifier))
            if query is not None and query.number < packet.number and query.timestamp <= packet.timestamp:
                matches.append(Transaction(query, packet, message))
    return matches


def tcp_contents(packets):
    """Yield reassembled contiguous direction data with packet attribution."""
    segments = [packet for packet in packets if packet.payload]
    if not segments:
        return
    first_sequence = segments[0].sequence

    def offset(sequence):
        return (sequence - first_sequence + (1 << 31)) % (1 << 32) - (1 << 31)

    segments.sort(key=lambda packet: (offset(packet.sequence), packet.number))
    base = offset(segments[0].sequence)
    combined = bytearray()
    positions = []
    for packet in segments:
        start = offset(packet.sequence) - base
        if start > len(combined):
            yield bytes(combined), positions
            base += start
            start = 0
            combined.clear()
            positions = []
        skipped = len(combined) - start
        if skipped < len(packet.payload):
            left = len(combined)
            combined.extend(packet.payload[skipped:])
            positions.append((left, len(combined), packet.number))
    yield bytes(combined), positions


def at_position(positions, offset):
    return next(number for start, end, number in positions if start <= offset < end)


def http_response(packets, endpoint, observation):
    window = in_window(packets, observation)
    request_pattern = re.compile(rb"\AGET /" + endpoint.encode("ascii") + rb" HTTP/1\.[01]\r\n")
    response_pattern = re.compile(rb"\AHTTP/1\.[01] ([0-9]{3})\b")
    candidates = {packet.source for packet in window if packet.protocol == 6 and packet.destination == WEB}
    matches = []
    for client in candidates:
        upstream = [p for p in window if p.protocol == 6 and p.source == client and p.destination == WEB]
        requests = [at_position(spans, 0) for data, spans in tcp_contents(upstream) if request_pattern.search(data)]
        if len(requests) != 1:
            continue
        downstream = [p for p in window if p.protocol == 6 and p.source == WEB and p.destination == client]
        for data, spans in tcp_contents(downstream):
            found = response_pattern.search(data)
            if found:
                number = at_position(spans, 0)
                require(requests[0] < number and int(found[1]) == observation["status"],
                        f"HTTP response mismatch for /{endpoint}")
                matches.append((requests[0], number))
    require(len(matches) == 1, f"Expected one captured GET and response for /{endpoint}")
    return matches[0]


def query_flows(packets):
    clients = {p.source for p in packets if p.protocol == 6 and p.source[0] == DB_CLIENT and p.destination == DB}
    for client in clients:
        upstream = [p for p in packets if p.protocol == 6 and p.source == client and p.destination == DB]
        downstream = [p for p in packets if p.protocol == 6 and p.source == DB and p.destination == client]
        for syn in upstream:
            if syn.flags & 0x17 != 2:
                continue
            client_next = (syn.sequence + 1) % (1 << 32)
            for synack in downstream:
                if synack.number <= syn.number or synack.flags & 0x17 != 18 or synack.acknowledgement != client_next:
                    continue
                server_next = (synack.sequence + 1) % (1 << 32)
                ack = next((p for p in upstream if p.number > synack.number and p.flags & 0x17 == 16
                            and p.sequence == client_next and p.acknowledgement == server_next), None)
                if ack is None:
                    continue
                for data, spans in tcp_contents(upstream):
                    index = data.find(QUERY_MESSAGE)
                    if index >= 0 and (number := at_position(spans, index)) >= ack.number:
                        yield (syn.number, synack.number, ack.number, number)


def record_transaction(transaction):
    return {
        "query_packet": transaction.query.number,
        "response_packet": transaction.reply.number,
        "transaction_id": transaction.message.identifier,
        "client_port": transaction.query.source[1],
        "server": f"{DNS[0]}:{DNS[1]}",
        "name": NAME,
        "rcode": transaction.message.rcode,
    }


def ordered(packets, *numbers):
    stamps = {packet.number: packet.timestamp for packet in packets}
    return all(a < b and stamps[a] <= stamps[b] for a, b in zip(numbers, numbers[1:]))


def positive_path(packets, observation, request, response):
    window = in_window(packets, observation)
    found = {(syn, synack, ack, seeded) for syn, synack, ack, seeded in query_flows(window)}
    require(len(found) == 1, "Expected one established PostgreSQL connection with the seeded query")
    syn, synack, ack, seeded = next(iter(found))
    transactions = dns_transactions(window)
    require(transactions and all(t.message.rcode == 0 for t in transactions),
            "Expected successful DNS A lookup")
    candidates = [t for t in transactions if ordered(window, request, t.query.number, t.reply.number,
                                                     syn, synack, ack, seeded, response)]
    require(candidates, "Database TCP started before the matching DNS response or after HTTP completed")
    address = (NAME, 1, 1, IPv4Address(DB[0]).packed)
    require(all(address in t.message.answers for t in transactions), "DNS answer did not identify the expected database")
    require(all(all(row == address for row in t.message.answers) for t in transactions),
            "DNS answers included another address or resource record")
    outcome = record_transaction(candidates[0])
    outcome.update(answer=DB[0], database_handshake=[syn, synack, ack], seeded_sql_packet=seeded)
    return outcome


def classify_fault(packets, observation, request, response):
    window = in_window(packets, observation)
    if any(p.protocol == 6 and (p.source[1] == DB[1] or p.destination[1] == DB[1]) for p in window):
        return {"verdict": INSUFFICIENT, "reason": "Database-port TCP traffic contradicts resolution-only failure"}, []
    transactions = dns_transactions(window)
    explicit = [t for t in transactions if t.message.rcode == 3 and not t.message.answers
                and ordered(window, request, t.query.number, t.reply.number, response)]
    if not explicit or len(explicit) != len(transactions):
        return {"verdict": INSUFFICIENT, "reason": "No uncontradicted matching NXDOMAIN in the failed request"}, []
    primary = explicit[0]
    result = record_transaction(primary)
    result.update(verdict="name-resolution failure", database_tcp_packets=[])
    return result, [transaction.reply.number for transaction in explicit]


def direct_ip_control(path, packets, requests):
    control = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(control["before"], str) and control["before"] and control["before"] == control["after"],
            "PostgreSQL process identity changed across the exercise")
    direct = control["direct_ip"]
    start, end = direct["started"], direct["ended"]
    require(all(type(value) in (int, float) and math.isfinite(value) for value in (start, end))
            and requests["fault"]["items"]["ended"] <= start < end <= requests["recovery"]["health"]["started"],
            "Direct-IP control overlaps a named request window")
    require(direct["destination"] == DB[0] and direct["items"] == SEED_ITEMS,
            "Direct-IP control did not return the expected seeded data")
    interval = in_window(packets, direct)
    require(not any(p.protocol == 17 and DNS in (p.source, p.destination) for p in interval),
            "DNS traffic appeared in the direct-IP control")
    flows = {(syn, synack, ack, sql) for syn, synack, ack, sql in query_flows(interval)
             if ordered(interval, syn, synack, ack, sql)}
    require(len(flows) == 1, "No unique seeded SQL flow was captured for the direct-IP control")
    syn, synack, ack, sql = next(iter(flows))
    return {"destination": DB[0], "database_handshake": [syn, synack, ack], "seeded_sql_packet": sql,
            "unchanged_postmaster_start": control["before"]}


def verify(root):
    """Return JSON-compatible findings. Raise ValueError on absent or invalid evidence."""
    root = Path(root)
    requests = json.loads((root / "requests.json").read_text(encoding="utf-8"))
    packets = decode_pcap(root / "dns.pcap")
    reports = {}
    last_end = float("-inf")
    for phase in ("baseline", "fault", "recovery"):
        rows = requests[phase]
        for path in ("health", "items"):
            obs = rows[path]
            start, end, duration = (obs[field] for field in ("started", "ended", "seconds"))
            require(all(type(value) in (int, float) and math.isfinite(value) for value in (start, end, duration))
                    and last_end <= start <= end and 0 <= duration <= 8,
                    f"{phase}/{path}: invalid or overlapping timing or missed 8-second deadline")
            status = 503 if phase == "fault" and path == "items" else 200
            require(type(obs["status"]) is int and obs["status"] == status,
                    f"{phase}/{path}: expected HTTP {status}")
            if path == "health":
                require(obs["body"] == {"status": "ok"}, f"{phase}/health: incorrect fixture body")
            elif phase != "fault":
                require(obs["body"] == SEED_ITEMS, f"{phase}/items: incorrect seeded rows")
            request, response = http_response(packets, path, obs)
            last_end = end
            if path == "health":
                health_packet = response
        reports[phase] = {"health_response_packet": health_packet, "items_request_packet": request,
                          "items_response_packet": response, "items_seconds": duration}
        if phase != "fault":
            reports[phase].update(positive_path(packets, obs, request, response))
            continue

        result, numbers = classify_fault(packets, obs, request, response)
        require(result["verdict"] == "name-resolution failure", f"Fault not proven: {result.get('reason')}")
        reports[phase].update(result)
        removed = [packet for packet in packets if packet.number not in numbers]
        shifted = [replace(packet, timestamp=obs["ended"] + 1) if packet.number in numbers else packet
                   for packet in packets]
        controls = {
            "missing_response": classify_fault(removed, obs, request, response)[0]["verdict"],
            "response_outside_request": classify_fault(shifted, obs, request, response)[0]["verdict"],
        }
        require(all(verdict == INSUFFICIENT for verdict in controls.values()), "DNS negative control failed")
    reports["negative_controls"] = controls
    control_path = root / "postgres-control.json"
    if control_path.exists():
        reports["postgresql_control"] = direct_ip_control(control_path, packets, requests)
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Evidence directory with dns.pcap and requests.json")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.root), indent=2, sort_keys=True))
    except (OSError, TypeError, ValueError, KeyError, struct.error) as error:
        print(f"DNS verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
