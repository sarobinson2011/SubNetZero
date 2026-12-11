"""Validate the sealed prior four-fault evidence."""

from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re


KIT = Path(__file__).resolve().parent
ACCEPTED_KIT = "246bfba91777f9f24f8901d41ee72204aa0a55303ff6340b39d8c7d2029b7d7f"
CASES = tuple(f"case-{number:02}" for number in range(1, 7))
CAUSES = {"database stopped", "policy denial", "query timeout", "name-resolution failure", "healthy",
          "insufficient evidence"}
BALANCE = Counter({label: 1 if label in ("healthy", "insufficient evidence") else 2 for label in CAUSES})
LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def read(path):
    return json.loads(path.read_text())


def inventory(root, name):
    rows = {}
    manifest = root / name
    require(manifest.is_file() and not manifest.is_symlink(), f"Missing or unsafe manifest: {name}")
    for line in manifest.read_text().splitlines():
        match = LINE.fullmatch(line)
        require(match is not None, f"Malformed entry in {name}")
        expected, relative = match.groups()
        parsed = PurePosixPath(relative)
        require(not parsed.is_absolute() and str(parsed) == relative
                and relative not in rows and all(part not in ("..", ".") for part in parsed.parts),
                f"Unsafe or duplicate manifest path: {relative}")
        target = root / relative
        require(target.is_file() and target.resolve() == target, f"Missing or unsafe file: {relative}")
        require(digest(target) == expected, f"SHA-256 mismatch: {relative}")
        rows[relative] = expected
    require(rows, f"Empty manifest: {name}")
    return rows


def admit(source):
    require(source.is_dir(), f"Accepted four-fault evidence is unavailable at {source}")
    rows = inventory(source, "SHA256SUMS")
    required = {"result.json", "receipt.json", "RAW-SHA256SUMS", "REVIEWER-SHA256SUMS", "verdict-binding.json",
                "verdicts.json", "private/answer-key.json", "private/ANSWER-KEY-SHA256"}
    require(required.issubset(rows), "Source evidence is missing a required manifest entry")
    result = read(source / "result.json")
    receipt = read(source / "receipt.json")
    require(result["score"] == result["case_count"] == 10 and result["teardown"] == "verified",
            "Source did not pass all ten cases and teardown")
    require(receipt["kit_sha256"] == ACCEPTED_KIT and receipt["teardown"] == "verified",
            "Source receipt does not match the accepted four-fault kit")
    binding = read(source / "verdict-binding.json")
    for key, path in (("raw_manifest_sha256", "RAW-SHA256SUMS"), ("reviewer_manifest_sha256", "REVIEWER-SHA256SUMS"),
                      ("verdicts_sha256", "verdicts.json"), ("answer_key_commitment_sha256", "private/answer-key.json")):
        require(binding[key] == rows[path], f"Verdict binding differs for {path}")
    commitment = (source / "private/ANSWER-KEY-SHA256").read_text()
    require(commitment == f'{rows["private/answer-key.json"]}  answer-key.json\n',
            "Source answer-key commitment differs")
    require(all(rows.get(path) == checksum for path, checksum in inventory(source, "RAW-SHA256SUMS").items()),
            "Raw files do not match the final source manifest")
    require(all(rows.get(path) == checksum for path, checksum in inventory(source, "REVIEWER-SHA256SUMS").items()),
            "Reviewer files do not match the final source manifest")

    expected = read(source / "private/answer-key.json")
    actual = read(source / "verdicts.json")
    require(set(expected) == set(actual) and len(expected) == 10, "Source case IDs differ")
    require(Counter(value["expected"] for value in expected.values()) == BALANCE, "Source case allocation differs")
    for case, row in expected.items():
        require(row["expected"] == actual[case]["verdict"] and actual[case]["evidence"],
                f"Previously accepted verdict is missing or differs for {case}")
        private = f"private/{case}"
        capture = "dns.pcap" if row["expected"] == "name-resolution failure" else "case.pcap"
        needed = {f"{private}/{capture}", f"{private}/requests.json", f"reviewer-summaries/{case}/public.json"}
        require(needed.issubset(rows), f"Source case files not covered by its manifest: {case}")
    return digest(source / "SHA256SUMS")


