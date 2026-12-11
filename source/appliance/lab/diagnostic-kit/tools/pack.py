"""Build a blinded learner pack and a private rubric from accepted evidence."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import secrets
import struct

from . import legacy_reconstruct, verify_dns


_CASES = tuple(f"case-{number:02d}" for number in range(1, 11))
_BALANCE = Counter({"database stopped": 2, "policy denial": 2, "query timeout": 2,
                    "name-resolution failure": 2, "healthy": 1, "insufficient evidence": 1})
_DNS = "name-resolution failure"
_INCOMPLETE = "insufficient evidence"
_STOP = ("database system is shut down", "postgresql stopped")
_READY = ("database system is ready to accept connections", "postgresql healthy after restart")
_PREFIX = re.compile(r"^[A-Za-z0-9_.-]+\s*\|\s*")
_TIMEOUT = ("canceling statement due to statement timeout", "cancelling statement due to statement timeout")
_POLICY = ("pg_hba.conf rejects connection",)
_HTTP_PATHS = ("health", "items")


def _require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _accepted_labels(source):
    score = _read(source / "result.json")
    _require(score.get("score") == score.get("case_count") == len(_CASES) and score.get("teardown") == "verified"
             and score.get("balance") == dict(_BALANCE), "Source must be a completed 10/10 four-fault run")
    private = source / "private"
    binding = _read(source / "verdict-binding.json")
    commitment = _digest(private / "answer-key.json")
    _require((private / "ANSWER-KEY-SHA256").read_text(encoding="ascii") == f"{commitment}  answer-key.json\n",
             "Answer key fails its original commitment")
    for key, expected in (
        ("answer_key_commitment_sha256", commitment),
        ("raw_manifest_sha256", _digest(source / "RAW-SHA256SUMS")),
        ("reviewer_manifest_sha256", _digest(source / "REVIEWER-SHA256SUMS")),
        ("verdicts_sha256", _digest(source / "verdicts.json")),
    ):
        _require(binding.get(key) == expected, f"Accepted verdict binding mismatch for {key}")
    plan = _read(private / "answer-key.json")
    verdicts = _read(source / "verdicts.json")
    _require(set(plan) == set(verdicts) == set(_CASES), "Original case identifiers do not match")
    labels = {case: plan[case]["expected"] for case in _CASES}
    _require(Counter(labels.values()) == _BALANCE, "Accepted answer-key labels do not match the expected balance")
    _require(all(verdicts[case]["verdict"] == label and verdicts[case]["evidence"] for case, label in labels.items()),
             "The supplied verdicts do not agree with the sealed answer key")
    return labels


def _observations(private, label):
    path = private / "requests.json"
    if label == _DNS:
        raw = _read(path)["fault"]
    else:
        raw = {row["path"]: row for row in legacy_reconstruct.read_observations(path)}
    observed = {name: {key: raw[name][key] for key in ("status", "started", "ended")} for name in _HTTP_PATHS}
    health, items = (observed[name] for name in _HTTP_PATHS)
    _require(health["status"] == 200 and items["status"] == (200 if label == "healthy" else 503),
             "Request statuses disagree with the accepted case")
    _require(all(type(row["status"]) is int and all(
        type(row[key]) in (int, float) and math.isfinite(row[key]) for key in ("started", "ended")
    ) for row in observed.values()) and health["started"] <= health["ended"] <= items["started"] <= items["ended"],
             "The scored HTTP request windows are invalid")
    return observed


def _http_packets(capture, observed, label):
    if label == _DNS:
        packets = verify_dns.decode_pcap(capture)
        return {name: verify_dns.http_response(packets, name, observed[name])[1] for name in _HTTP_PATHS}
    packets = legacy_reconstruct.load_capture(capture, {legacy_reconstruct.WEB})
    return {name: legacy_reconstruct.find_http_response(packets, {"path": name, **observed[name]})
            for name in _HTTP_PATHS}


def _crop_capture(original, target, observed, redacted):
    remapped = {}
    with original.open("rb") as source, target.open("xb") as output:
        header = source.read(24)
        _require(len(header) == 24 and header[:4] in verify_dns.PCAP_FORMAT, "Expected a classic PCAP")
        endian, precision = verify_dns.PCAP_FORMAT[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack_from(f"{endian}HHIIII", header, 4)
        _require((major, minor, link & 0xFFFF) == (2, 4, 276), "Expected PCAP 2.4 with Linux SLL2")
        output.write(header)
        number = 0
        while record := source.read(16):
            number += 1
            _require(len(record) == 16, f"Truncated PCAP record {number}")
            seconds, fraction, captured, full = struct.unpack(f"{endian}IIII", record)
            _require(fraction < precision and 0 < captured == full <= min(snaplen, 262144),
                     f"Invalid PCAP record {number}")
            frame = source.read(captured)
            _require(len(frame) == captured, f"Truncated PCAP frame {number}")
            stamp = seconds + fraction / precision
            if not any(row["started"] <= stamp <= row["ended"] for row in observed.values()):
                continue
            if redacted:
                packet = verify_dns.unpack_network(frame, number, stamp)
                if not (packet and packet.protocol == 6 and verify_dns.WEB in (packet.source, packet.destination)):
                    continue
            remapped[number] = len(remapped) + 1
            output.write(record)
            output.write(frame)
    _require(remapped, "No packets fell within the scored request windows")
    return remapped


def _log_fields(row):
    line = _PREFIX.sub("", row["line"], count=1)
    stamp, separator, message = line.partition(" ")
    _require(separator and message.strip(), "Incomplete timestamped service log")
    value = datetime.fromisoformat(stamp)
    _require(value.tzinfo is not None, "Service log timestamp has no timezone")
    normalized = stamp if stamp.endswith("Z") else value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value.timestamp(), normalized, message.lstrip()


def _stop_log(logs, before):
    stop = None
    for row in logs:
        if row["source"] != "postgresql" or _log_fields(row)[0] > before:
            continue
        message = row["line"].casefold()
        if any(signal in message for signal in _STOP):
            stop = row
        elif any(signal in message for signal in _READY):
            stop = None
    _require(stop is not None, "The stopped-database case lacks an unresolved stop log")
    return stop


def _matching_error(summary, sqlstate, markers, before, after=0):
    for error in summary["database"]["postgres_errors"]:
        message = error["message"].casefold()
        if error["sqlstate"] != sqlstate or not after < error["packet"] < before or not any(
            marker in message for marker in markers
        ):
            continue
        matching = [row for row in summary["logs"] if row["source"] == "postgresql" and message in row["line"].casefold()]
        if matching:
            return error["packet"], matching[0]
    raise ValueError(f"No PostgreSQL {sqlstate} wire error and matching log")


def _fault_evidence(summary, label, http, items):
    database = summary.get("database")
    if label == _INCOMPLETE:
        _require(database is None and summary["logs"] == [] and "dns" not in summary,
                 "The incomplete-evidence case is not redacted in the original review")
        return [("HTTP /health 200", http["health"])], []
    if label == _DNS:
        dns = summary["dns"]
        _require(database is None and dns["name"] == verify_dns.NAME and dns["rcode"] == 3
                 and dns["database_tcp_packets"] == [] and dns["http_items_packet"] == http["items"]
                 and 0 < dns["query_packet"] < dns["response_packet"] < http["items"],
                 "DNS evidence does not agree with the scored HTTP window")
        marker = f"DNS NXDOMAIN for {verify_dns.NAME.rstrip('.')}"
        rows = [row for row in summary["logs"] if row["source"] == "web" and row["line"].endswith(" " + marker)]
        _require(len(rows) == 1, "Expected one DNS NXDOMAIN web log")
        return [("DNS NXDOMAIN response", dns["response_packet"])], [("Matching web NXDOMAIN log", rows[0])]

    _require(database["http_items_packet"] == http["items"], "Database summary HTTP packet does not match the capture")
    if label == "database stopped":
        return [], [("Unresolved PostgreSQL stop log", _stop_log(summary["logs"], items["started"]))]
    if label == "policy denial":
        packet, row = _matching_error(summary, "28000", _POLICY, http["items"])
        return [("PostgreSQL 28000 rejection", packet)], [("Matching PostgreSQL rejection log", row)]

    query = database["sql_packet"]
    _require(database["seeded_query_on_wire"] is True and type(query) is int and 0 < query < http["items"],
             "Expected one seeded SQL packet before the items response")
    packets = [("Seeded SQL query", query)]
    if label == "healthy":
        return packets, []
    packet, row = _matching_error(summary, "57014", _TIMEOUT, http["items"], after=query)
    return packets + [("PostgreSQL 57014 statement timeout", packet)], [("Matching PostgreSQL timeout log", row)]


def _normalize_logs(private, groups, items, label):
    lines = []
    references = []
    for name, row in groups:
        service = row["source"]
        filename = "services.log" if label == _DNS else f"{service}.log"
        raw = (private / filename).read_text(encoding="utf-8").splitlines()
        _require(row["line"] in raw, "Reviewer citation is absent from the raw service log")
        when, stamp, message = _log_fields(row)
        if label == "database stopped":
            window = _read(private / "window.json")
            _require(window["log_started"] <= when <= items["started"], "Stop log is outside the case window")
        else:
            _require(items["started"] <= when <= items["ended"] + 1, "Error log is outside the case window")
        lines.append(f"{stamp} {service} {message}")
        references.append({"label": name, "any_of": [f"log:{len(lines)}"]})
    return lines, references


def _build_case(source, case, label, output):
    private = source / "private" / case
    observed = _observations(private, label)
    summary = _read(source / "reviewer-summaries" / case / "public.json")
    _require(summary["http"] == {name: value["status"] for name, value in observed.items()},
             "Reviewer summary disagrees with the recorded HTTP status")
    capture = private / ("dns.pcap" if label == _DNS else "case.pcap")
    http = _http_packets(capture, observed, label)
    packet_groups, log_groups = _fault_evidence(summary, label, http, observed["items"])
    lines, log_requirements = _normalize_logs(private, log_groups, observed["items"], label)
    output.mkdir()
    remapped = _crop_capture(capture, output / "capture.pcap", observed, label == _INCOMPLETE)
    packet_groups.insert(0, (f"HTTP /items {observed['items']['status']}", http["items"]))
    _require(all(type(packet) is int and packet in remapped for _, packet in packet_groups),
             "A decisive packet disappeared when cropping to the scored request windows")
    requirements = [{"label": name, "any_of": [f"packet:{remapped[number]}"]} for name, number in packet_groups]
    _write(output / "observations.json", observed)
    (output / "service.log").write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return {"verdict": label, "requirements": requirements + log_requirements,
            "valid_references": [f"packet:{number}" for number in remapped.values()]
            + [f"log:{number}" for number in range(1, len(lines) + 1)]}


def build(source: Path, destination: Path) -> dict:
    """Select, shuffle and recrop one example of each accepted diagnosis."""
    source = Path(source).resolve(strict=True)
    destination = Path(destination).resolve(strict=True)
    _require(destination != source and source not in destination.parents,
             "The learner pack must be outside the accepted source evidence")
    labels = _accepted_labels(source)
    sampler = secrets.SystemRandom()
    selected = [sampler.choice([case for case, verdict in labels.items() if verdict == label]) for label in _BALANCE]
    sampler.shuffle(selected)

    learner, grading = destination / "learner", destination / "grading"
    _require(not any(path.exists() or path.is_symlink() for path in (learner, grading)), "Pack already exists")
    learner.mkdir()
    grading.mkdir(mode=0o700)
    mapping = {f"case-{number:02d}": case for number, case in enumerate(selected, 1)}
    rubric = {}
    for neutral, original in mapping.items():
        try:
            rubric[neutral] = _build_case(source, original, labels[original], learner / neutral)
        except (OSError, KeyError, TypeError, ValueError, struct.error) as error:
            raise ValueError(f"Could not build learner {neutral}: {error}") from error
    _write(grading / "rubric.json", {"schema": 1, "cases": rubric})
    return {"source_manifest_sha256": _digest(source / "SHA256SUMS"), "source_mapping": mapping}
