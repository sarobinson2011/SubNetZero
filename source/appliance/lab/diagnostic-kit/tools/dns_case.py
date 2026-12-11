#!/usr/bin/env python3
"""Reconstruct one blinded DNS case from the verified raw lab evidence."""

import argparse
from datetime import datetime
import json
import math
from pathlib import Path
import re
import struct
import sys

import verify_dns


_NXDOMAIN_MESSAGE = f"DNS NXDOMAIN for {verify_dns.NAME.rstrip('.')}"
_LOG_LINE = re.compile(
    r"^(?:(?P<service>[a-zA-Z0-9_.-]+)\s*\|\s*)?"
    r"(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}))"
    r"\s+(?P<message>.*)$"
)
_WEB_SERVICE = re.compile(r"(?:steve-vn[-_])?web(?:[-_]\d+)?")


def _fault_log(path, start, end):
    for line in path.read_text(encoding="utf-8").splitlines():
        record = _LOG_LINE.fullmatch(line)
        if record is None:
            continue
        service, stamp, message = record.groups()
        if service is not None and not _WEB_SERVICE.fullmatch(service):
            continue
        if message != _NXDOMAIN_MESSAGE and not message.endswith(" " + _NXDOMAIN_MESSAGE):
            continue
        try:
            when = datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            continue
        if start <= when <= end + 1:
            return line
    raise ValueError("No timestamped web NXDOMAIN log matches the failed /items request")


def _packet_sequence(numbers):
    return all(type(number) is int and number > 0 for number in numbers) and all(
        earlier < later for earlier, later in zip(numbers, numbers[1:])
    )


def reconstruct(root: Path) -> dict:
    """Verify the DNS exercise and return the fault-only evidence for review."""
    root = Path(root)
    result = verify_dns.verify(root)
    if not all(phase in result for phase in ("baseline", "fault", "recovery")):
        raise ValueError("Expected verified DNS baseline, fault and recovery")

    control = result.get("postgresql_control")
    if not isinstance(control, dict):
        raise ValueError("Missing verified direct-IP PostgreSQL control")
    handshake = control.get("database_handshake")
    if (
        control.get("destination") != verify_dns.DB[0] or not isinstance(handshake, list) or len(handshake) != 3
        or not _packet_sequence([*handshake, control.get("seeded_sql_packet")])
        or not isinstance(control.get("unchanged_postmaster_start"), str) or not control["unchanged_postmaster_start"]
    ):
        raise ValueError("Incomplete verified direct-IP PostgreSQL control")

    expected_controls = dict.fromkeys(("missing_response", "response_outside_request"), verify_dns.INSUFFICIENT)
    if result.get("negative_controls") != expected_controls:
        raise ValueError("Both DNS abstention controls must return insufficient evidence")

    fault = result["fault"]
    packets = [fault.get(field) for field in ("query_packet", "response_packet", "items_response_packet")]
    if (
        fault.get("verdict") != "name-resolution failure" or fault.get("name") != verify_dns.NAME
        or type(fault.get("rcode")) is not int or fault["rcode"] != 3
        or fault.get("database_tcp_packets") != [] or not _packet_sequence(packets)
    ):
        raise ValueError("The failed /items request lacks a verified DNS NXDOMAIN packet sequence")

    requests = json.loads((root / "requests.json").read_text(encoding="utf-8"))["fault"]
    items = requests["items"]
    start, end = items["started"], items["ended"]
    if (
        requests["health"]["status"] != 200 or items["status"] != 503
        or items["body"] != {"error": "database unavailable"}
        or not all(type(value) in (int, float) and math.isfinite(value) for value in (start, end)) or start > end
    ):
        raise ValueError("Invalid HTTP observations for the verified DNS fault")

    return {
        "http": {"health": 200, "items": 503},
        "database": None,
        "logs": [{"source": "web", "line": _fault_log(root / "services.log", start, end)}],
        "dns": {
            "name": verify_dns.NAME,
            "rcode": 3,
            "query_packet": packets[0],
            "response_packet": packets[1],
            "http_items_packet": packets[2],
            "database_tcp_packets": [],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory of raw DNS exercise evidence")
    args = parser.parse_args()
    try:
        print(json.dumps(reconstruct(args.root), indent=2, sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError, struct.error) as error:
        print(f"DNS case reconstruction failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
