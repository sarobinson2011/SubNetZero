#!/usr/bin/env python3
"""Review one target service inside each shared SubNetZero capture."""

import argparse
import importlib.util
import json
import math
from pathlib import Path
import re
import sys


TARGET_WEB = "172.28.231.10"
TARGET_OBSERVER = "172.28.231.30"
TARGET_WEB_B = "172.28.232.10"
TARGET_POSTGRES = "172.28.232.20"
DNS = ("127.0.0.1", 1053)
STOP = ("database system is shut down", "postgresql stopped")
READY = ("database system is ready to accept connections", "postgresql healthy after restart")
POLICY = ("pg_hba.conf rejects connection",)
TIMEOUT = ("canceling statement due to statement timeout", "cancelling statement due to statement timeout")
NXDOMAIN = re.compile(r"(?:^|\s)DNS NXDOMAIN for database\.subnetzero\.test\.?$")
CASES = tuple(f"case-{number:02}" for number in range(1, 13))


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def local_file(path):
    require(path.resolve() == path and path.is_file(), f"Expected regular evidence file {path}")
    return path


def tool(filename):
    path = local_file(Path(__file__).resolve().parent / f"{filename}.py")
    name = f"_subnetzero_shared_reviewer_{filename}"
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f"Cannot load parser {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def read_json(path):
    return json.loads(local_file(path).read_text(encoding="utf-8"))


def epoch(value):
    return type(value) in (int, float) and math.isfinite(value)


def observations(path):
    result = read_json(path)
    require(isinstance(result, dict) and set(result) == {"health", "items"}, "Expected health and items observations")
    for endpoint, row in result.items():
        require(isinstance(row, dict) and type(row.get("status")) is int
                and all(epoch(row.get(key)) for key in ("started", "ended"))
                and row["started"] <= row["ended"], f"Invalid target /{endpoint} observation")
    require(result["health"]["ended"] <= result["items"]["started"], "Target request windows overlap")
    return result


def target_logs(path, health, items):
    records = read_json(path)
    require(isinstance(records, list), "Service logs must be a list")
    result = []
    lower, upper = health["started"] - 1, items["ended"] + 1
    for number, row in enumerate(records, 1):
        require(isinstance(row, dict) and epoch(row.get("ts"))
                and all(isinstance(row.get(field), str) for field in ("address", "service", "message")),
                f"Malformed service log record {number}")
        origin = row["service"], row["address"]
        if origin in (("web", TARGET_WEB), ("postgresql", TARGET_POSTGRES)) and lower <= row["ts"] <= upper:
            result.append((number, row["ts"], row["service"], row["message"]))
    return sorted(result, key=lambda row: (row[1], row[0]))


def target_packet(packet):
    source, dest = packet.source, packet.destination
    if packet.protocol == 17:
        return source[0] == dest[0] == DNS[0] and DNS in (source, dest)
    if packet.protocol != 6:
        return False
    return (
        (source == (TARGET_WEB, 8080) and dest[0] == TARGET_OBSERVER)
        or (dest == (TARGET_WEB, 8080) and source[0] == TARGET_OBSERVER)
        or (source == (TARGET_POSTGRES, 5432) and dest[0] == TARGET_WEB_B)
        or (dest == (TARGET_POSTGRES, 5432) and source[0] == TARGET_WEB_B)
    )


def contains(text, signals):
    return any(signal in text.casefold() for signal in signals)


def postgres_lifecycle(logs, items):
    active_stop = None
    contradictory = False
    for number, when, service, message in logs:
        if service != "postgresql" or when > items["ended"]:
            continue
        if when <= items["started"]:
            if contains(message, STOP):
                active_stop = number
            elif contains(message, READY):
                active_stop = None
        elif contains(message, STOP) or (active_stop and contains(message, READY)):
            contradictory = True
    return active_stop, contradictory


def matched_error(facts, logs, low, high, sqlstate, reason):
    matches = {
        (error["packet"], number)
        for error in facts["postgres_errors"]
        if (error["sqlstate"] == sqlstate and low < error["packet"] < high and contains(error["message"], reason))
        for number, _, service, message in logs
        if service == "postgresql" and error["message"].casefold() in message.casefold()
    }
    return next(iter(matches)) if len(matches) == 1 else None


def answer(verdict, references, reason):
    return {"verdict": verdict, "references": references, "reason": reason}


def review(case_dir):
    """Return one diagnosis based only on target packets, logs and request windows."""
    case_dir = Path(case_dir).resolve()
    postgres, dns = tool("legacy_reconstruct"), tool("verify_dns")
    recorded = observations(case_dir / "observations.json")
    health, items = recorded["health"], recorded["items"]
    pcap = local_file(case_dir / "shared.pcap")
    packets = [packet for packet in dns.decode_pcap(pcap) if target_packet(packet)]
    _, health_reply = dns.http_response(packets, "health", health)
    item_get, item_reply = dns.http_response(packets, "items", items)
    scoped_logs = target_logs(case_dir / "logs.json", health, items)
    recent = [row for row in scoped_logs if items["started"] <= row[1] <= items["ended"] + 1]
    pg_packets = postgres.load_capture(pcap, {postgres.DATABASE})
    pg = postgres.database_facts(postgres.request_window(pg_packets, items), item_reply)
    stopped, lifecycle_conflict = postgres_lifecycle(scoped_logs, items)
    nx_logs = [row for row in recent if row[2] == "web" and NXDOMAIN.search(row[3].rstrip())]
    pg_logs = [row for row in recent if row[2] == "postgresql" and contains(row[3], (*POLICY, *TIMEOUT))]
    item_packets = dns.in_window(packets, items)
    database_packets = any(packet.protocol == 6 and 5432 in (packet.source[1], packet.destination[1])
                           for packet in item_packets)
    database_activity = pg["database_tcp_open"] or any(
        packet.protocol == 6 and packet.source == (TARGET_POSTGRES, 5432)
        and (packet.payload or packet.flags & 0x17 == 0x12) for packet in item_packets
    )
    health_ref, item_ref = f"packet:{health_reply}", f"packet:{item_reply}"
    abstain = answer(
        "insufficient evidence", [health_ref, item_ref],
        f"http-only: The target returned {health['status']} for /health and {items['status']} for /items. "
        "Target packets and logs do not establish one consistent cause in this request window.",
    )
    if lifecycle_conflict:
        return abstain

    query = pg["sql_packet"]
    if (health["status"], items["status"]) == (200, 200):
        if (pg["database_tcp_open"] and pg["seeded_query_on_wire"] and item_get < query < item_reply
                and not (stopped or pg["postgres_errors"] or nx_logs or pg_logs)):
            return answer("healthy", [item_ref, f"packet:{query}"],
                          "The seeded SQL reached the target PostgreSQL and /items returned HTTP 200.")
        return abstain
    if (health["status"], items["status"]) != (200, 503):
        return abstain

    resolution, _ = dns.classify_fault(packets, items, item_get, item_reply)
    wire_dns = resolution["verdict"] == "name-resolution failure"
    if wire_dns and len(nx_logs) == 1 and not (stopped or database_packets or pg_logs):
        return answer("name-resolution failure",
                      [item_ref, f"packet:{resolution['response_packet']}", f"log:{nx_logs[0][0]}"],
                      "The target DNS exchange returned a matching NXDOMAIN before HTTP 503, "
                      "with a matching target web log and no target database traffic.")
    if stopped and not (database_activity or pg["postgres_errors"] or wire_dns or nx_logs or pg_logs):
        return answer("database stopped", [item_ref, f"log:{stopped}"],
                      "A target PostgreSQL stop remained in effect when /items returned HTTP 503.")
    if stopped or not pg["database_tcp_open"] or wire_dns or nx_logs:
        return abstain

    errors = pg["postgres_errors"]
    if not pg["seeded_query_on_wire"] and errors and all(error["sqlstate"] == "28000" for error in errors):
        match = matched_error(pg, recent, item_get, item_reply, "28000", POLICY)
        if match and not any(contains(row[3], TIMEOUT) for row in pg_logs):
            packet, log = match
            return answer("policy denial", [item_ref, f"packet:{packet}", f"log:{log}"],
                          "Target PostgreSQL rejected the connection before the seeded query.")
    if (pg["seeded_query_on_wire"] and item_get < query < item_reply and errors
            and all(error["sqlstate"] == "57014" for error in errors)):
        match = matched_error(pg, recent, query, item_reply, "57014", TIMEOUT)
        if match and not any(contains(row[3], POLICY) for row in pg_logs):
            packet, log = match
            return answer("query timeout", [item_ref, f"packet:{query}", f"packet:{packet}", f"log:{log}"],
                          "Target PostgreSQL received the seeded query and emitted a matching statement timeout.")
    return abstain


def review_directory(root):
    root = Path(root).resolve()
    cases = [root / case for case in CASES if (root / case).exists() or (root / case).is_symlink()]
    require(cases, "No numbered cases in reviewer directory")
    results = {}
    for path in cases:
        require(path.resolve() == path and path.is_dir(), f"Invalid numbered case directory {path}")
        try:
            results[path.name] = review(path)
        except (OSError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path.name}: {error}") from None
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path, help="Directory with up to twelve numbered reviewer cases")
    args = parser.parse_args()
    try:
        print(json.dumps(review_directory(args.cases), indent=2))
    except (OSError, ValueError) as error:
        print(f"Shared-capture review failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
