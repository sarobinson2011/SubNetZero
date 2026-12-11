"""Check the exported appliance evidence without a running lab."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import tempfile
import zipfile
import zlib

KIT = Path(__file__).resolve().parent
APPLIANCE = KIT / "SubNetZero-Appliance-v3.zip"
APPLIANCE_HASH = "ef9e6bb0658df71c52cd87050f635ab89172c041ab9815e2c8149e74e5166b39"
MODES = {"normal", "diagnostic-reject", "diagnostic"}
CASES = {f"case-{number:02}" for number in range(1, 13)}
BALANCE = {"database stopped": 2, "policy denial": 2, "query timeout": 2,
           "name-resolution failure": 2, "healthy": 1, "insufficient evidence": 3}
ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, tarfile.TarError,
          zipfile.BadZipFile, zlib.error, RuntimeError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_inventory(root):
    manifest = root / "SHA256SUMS"
    require(manifest.is_file(), "Missing evidence manifest")
    names = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
    expected = set()
    for line in manifest.read_text().splitlines():
        checksum, separator, name = line.partition("  ")
        require(separator and name not in expected and name in names - {"SHA256SUMS"}
                and re.fullmatch(r"[0-9a-f]{64}", checksum), f"Invalid manifest entry: {name}")
        require(digest(root / name) == checksum, f"Evidence checksum mismatch: {name}")
        expected.add(name)
    require(expected and expected == names - {"SHA256SUMS"}, "Evidence manifest coverage differs")


def unpack(archive, root):
    try:
        with gzip.open(archive, "rb") as raw, tarfile.open(fileobj=raw, mode="r|") as package:
            names = set()
            for member in package:
                path = PurePosixPath(member.name)
                require(member.isfile() and not path.is_absolute() and ".." not in path.parts
                        and str(path) == member.name and member.name not in names,
                        f"Unsafe evidence archive member: {member.name}")
                names.add(member.name)
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                with package.extractfile(member) as source, target.open("xb") as output:
                    while data := source.read(1024 * 1024):
                        output.write(data)
            # Consume gzip through its footer, even after tar has seen its end marker.
            while raw.read(1024 * 1024):
                pass
    except (OSError, EOFError, tarfile.TarError, zlib.error) as error:
        raise ValueError(f"Unreadable or truncated evidence archive: {error}") from error


def extract_appliance(root):
    require(digest(APPLIANCE) == APPLIANCE_HASH, "Qualified appliance ZIP checksum mismatch")
    with zipfile.ZipFile(APPLIANCE) as package:
        package.extractall(root)
    return root / "SubNetZero-Appliance"


def check_diagnosis(data, appliance_case, reviewer, rejected):
    binding = read_json(data / "verdict-binding.json")
    for key, name in {
        "review_manifest_sha256": "REVIEW-SHA256SUMS", "verdicts_sha256": "verdicts.json",
        "reference_key_sha256": "private/reference-key.json",
        "committed_plan_sha256": "private/answer-key.json",
    }.items():
        require(binding[key] == digest(data / name), f"Diagnostic binding mismatch: {name}")
    require(binding["review_manifest_sha256"] == appliance_case["proof_sha256"],
            "Diagnostic proof differs from appliance receipt")
    collection = read_json(data / "private/raw/collection-receipt.json")
    require(collection["completed_cases"] == sorted(CASES) and collection["teardown"] == "verified",
            "Missing fresh collection or per-case teardown")
    for capture in sorted((data / "shared-cases").glob("*/shared.pcap")):
        require(capture.stat().st_size > 24, f"Empty shared capture: {capture.parent.name}")

    rebuilt = reviewer.review_directory(data / "shared-cases")
    submitted = read_json(data / "verdicts.json")
    answer_key = read_json(data / "private/answer-key.json")
    references = read_json(data / "private/reference-key.json")
    score = read_json(data / "result.json")
    decisions = score["decisions"]
    require(all(set(rows) == CASES for rows in (rebuilt, submitted, answer_key, references, decisions)),
            "Missing numbered cases")
    require(Counter(row["expected"] for row in answer_key.values()) == BALANCE, "Case balance differs")
    failures = {}
    for case in sorted(CASES):
        original = rebuilt[case]
        actual = submitted[case]
        policy = references[case]
        allowed = set(policy["allowed_references"])
        required = policy["required_references"]
        refs = set(original["references"])
        require(original["verdict"] == answer_key[case]["expected"] and original["reason"]
                and refs <= allowed and all(refs.intersection(group) for group in required),
                f"{case}: offline reconstruction does not support the reference verdict")
        if actual != original:
            added = actual["references"][-1:]
            require(rejected and case == "case-01" and len(added) == 1
                    and re.fullmatch(r"packet:[1-9][0-9]*", added[0]) and added[0] not in allowed
                    and actual == {**original, "references": original["references"] + added},
                    f"{case}: unexpected change to reconstructed verdict or references")
            packet_number = int(added[0].split(":")[1])
            packets = reviewer.tool("verify_dns").decode_pcap(data / "shared-cases" / case / "shared.pcap")
            require(any(packet.number == packet_number and not reviewer.target_packet(packet) for packet in packets),
                    f"{case}: rejected citation does not identify a packet outside the target flow")
            failures[case] = added[0]
        require(decisions[case]["pass"] is (case not in failures)
                and decisions[case]["verdict"] == actual["verdict"]
                and decisions[case]["references"] == actual["references"],
                f"{case}: independent review differs from appliance decision receipt")
    require(set(failures) == ({"case-01"} if rejected else set())
            and score["score"] == len(CASES) - len(failures), "Independent score differs from appliance receipt")
    return {"score": score["score"], "total": len(CASES), "rejected_citations": failures}


def inspect(archive, root, appliance_root):
    unpack(archive, root)
    require((root / "receipt.json").is_file(), "Missing appliance receipt: receipt.json")
    verify_inventory(root)
    receipt = read_json(root / "receipt.json")
    cases = receipt["cases"]
    require(receipt["result"] == "PASS" and set(cases) == MODES
            and len({item["vm"] for item in cases.values()}) == 3, "Appliance receipt did not record three fresh cases")
    sys.path.insert(0, str(appliance_root / "lab/diagnostic-kit/tools"))
    import reviewer
    expected = {"normal": ("0", "GUEST HEADLESS LIFECYCLE PASS"),
                "diagnostic-reject": ("3", "GUEST DIAGNOSTIC REJECTION VERIFIED"),
                "diagnostic": ("0", "GUEST DIAGNOSTIC PASS")}
    for mode, item in cases.items():
        case = root / "cases" / mode
        host = read_json(case / "host-receipt.json")
        output = case / "output"
        require(item["vm_removed"] is True and host == {**item, "mode": mode},
                f"{mode}: host teardown receipt mismatch")
        require("PASS: guest lab containers, networks and bridges removed" in (output / "teardown.log").read_text(),
                f"{mode}: guest teardown receipt missing")
        require(((output / "guest-exit-code").read_text().strip(), (output / "result.txt").read_text().strip())
                == expected[mode], f"{mode}: unexpected guest result")
    normal = root / "cases/normal"
    checksum, relative = (normal / "output/capture-after-teardown.sha256").read_text().strip().split("  ", 1)
    captures = list((normal / "output").glob("*/capture.pcap"))
    require(len(captures) == 1 and captures[0] == normal / relative and captures[0].stat().st_size > 24
            and digest(captures[0]) == checksum == cases["normal"]["proof_sha256"],
            "Normal post-teardown capture differs from receipt")
    return {
        "vms": {mode: item["vm"] for mode, item in cases.items()},
        "diagnostic": check_diagnosis(root / "cases/diagnostic/output/diagnostic", cases["diagnostic"], reviewer, False),
        "diagnostic_reject": check_diagnosis(root / "cases/diagnostic-reject/output/diagnostic",
                                            cases["diagnostic-reject"], reviewer, True),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="inner appliance-evidence.tar.gz")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="subnetzero-offline-") as directory:
            root = Path(directory)
            print(json.dumps(inspect(args.archive, root / "evidence", extract_appliance(root)), sort_keys=True))
    except ERRORS as error:
        parser.exit(1, f"FAIL: {error}\n")


if __name__ == "__main__":
    main()
