"""Verify the appliance evidence and recompute the blind verdicts offline."""
import argparse
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

from vm import KIT, HEX, digest, gate_guest, require
from collections import Counter

MODES = ("normal", "diagnostic-reject", "diagnostic")
BALANCE = Counter({"database stopped": 2, "policy denial": 2, "query timeout": 2,
                   "name-resolution failure": 2, "healthy": 1, "insufficient evidence": 3})


def read(path):
    return json.loads(path.read_text())


def check_manifest(root, manifest, files=None):
    seen = set()
    for line in manifest.read_text().splitlines():
        checksum, name = line.split("  ", 1)
        path = PurePosixPath(name)
        require(not path.is_absolute() and str(path) == name and ".." not in path.parts
                and name not in seen and HEX.fullmatch(checksum), f"Unsafe manifest entry: {name}")
        target = root / name
        require(target.is_file() and target.resolve() == target and digest(target) == checksum,
                f"Evidence checksum failed: {name}")
        seen.add(name)
    require(seen and (files is None or seen == files), "Incomplete evidence checksum manifest")


def guest_manifest(case):
    output = case / "output"
    manifest = output / "SHA256SUMS"
    names = {str(path.relative_to(case)) for path in output.rglob("*") if path.is_file() and path != manifest}
    check_manifest(case, manifest, names)
    return output


def verify_case(case, mode):
    output = guest_manifest(case)
    teardown = output / "teardown.log"
    require(teardown.is_file() and "PASS: guest lab containers, networks and bridges removed" in teardown.read_text(),
            "Guest teardown receipt missing")
    if mode == "normal":
        return gate_guest(output)

    data = output / "diagnostic"
    expected_exit = "3" if mode == "diagnostic-reject" else "0"
    expected_marker = "GUEST DIAGNOSTIC REJECTION VERIFIED" if mode == "diagnostic-reject" else "GUEST DIAGNOSTIC PASS"
    require((output / "guest-exit-code").read_text().strip() == expected_exit
            and (output / "result.txt").read_text().strip() == expected_marker, "Guest diagnostic outcome differs")
    receipt = read(data / "private/raw/collection-receipt.json")
    cases = [f"case-{number:02}" for number in range(1, 13)]
    require(receipt["completed_cases"] == cases and receipt["teardown"] == "verified",
            "Fresh collection or per-case teardown differs")

    check_manifest(data, data / "REVIEW-SHA256SUMS")
    binding = read(data / "verdict-binding.json")
    for key, name in (("review_manifest_sha256", "REVIEW-SHA256SUMS"), ("verdicts_sha256", "verdicts.json"),
                      ("reference_key_sha256", "private/reference-key.json"),
                      ("committed_plan_sha256", "private/answer-key.json")):
        require(binding[key] == digest(data / name), f"Diagnostic binding mismatch: {name}")
    require((data / "private/ANSWER-KEY-SHA256").read_text().strip()
            == f'{binding["committed_plan_sha256"]}  answer-key.json', "Answer key commitment differs")
    reference = read(data / "private/reference-key.json")
    recorded = read(data / "verdicts.json")
    require(set(recorded) == set(reference) == set(cases), "Missing numbered verdict or reference")
    rebuilt = subprocess.run(
        (sys.executable, "-B", str(KIT / "lab/diagnostic-kit/tools/reviewer.py"), str(data / "shared-cases")),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=True,
    )
    independent = json.loads(rebuilt.stdout)
    plan = read(data / "private/answer-key.json")
    require(set(plan) == set(cases) and Counter(row["expected"] for row in plan.values()) == BALANCE,
            "Invalid sealed case balance")
    decisions = read(data / "result.json")["decisions"]
    expected = read(data / "result.json")
    bad = []
    for name in cases:
        row = recorded[name]
        required = reference[name]
        refs = set(row["references"])
        if not refs.issubset(required["allowed_references"]):
            bad.append(name)
        require(row["verdict"] == plan[name]["expected"] and row["reason"]
                and all(refs.intersection(group) for group in required["required_references"]),
                f"{name}: unsupported verdict or missing decisive citation")
        require(required["overlapping_neighbor_packets"] and required["adjacent_target_lane_packets"],
                f"{name}: missing shared-trace control")
        require(decisions[name]["verdict"] == row["verdict"] and decisions[name]["references"] == row["references"],
                f"{name}: score receipt differs from the bound verdict")
    if mode == "diagnostic":
        require(not bad, f"Neighbour citation detected: {bad}")
        require(independent == recorded and expected["score"] == 12 and all(row["pass"] for row in decisions.values()),
                "Independent diagnostic replay differs from the recorded PASS")
    else:
        require(bad == ["case-01"] and expected["score"] == 11 and independent == read(data / "original-verdicts.json")
                and [name for name, row in sorted(decisions.items()) if not row["pass"]] == ["case-01"],
                "Controlled rejection was not restricted to the neighbour citation")
        clean = independent["case-01"]
        changed = recorded["case-01"]
        require(clean["verdict"] == changed["verdict"] and clean["reason"] == changed["reason"]
                and changed["references"][:-1] == clean["references"],
                "The rejection altered more than the injected citation")
    return binding["review_manifest_sha256"]


def verify(archive):
    with tempfile.TemporaryDirectory(prefix="subnetzero-appliance-verify-") as temp:
        root = Path(temp)
        with tarfile.open(archive, "r:gz") as package:
            members = package.getmembers()
            names = {member.name for member in members}
            require(len(names) == len(members) and all(
                member.isfile() and not PurePosixPath(member.name).is_absolute()
                and ".." not in PurePosixPath(member.name).parts and str(PurePosixPath(member.name)) == member.name
                for member in members), "Unsafe or duplicate appliance archive member")
            package.extractall(root, members=members, filter="data")
        check_manifest(root, root / "SHA256SUMS", names - {"SHA256SUMS"})
        receipt = read(root / "receipt.json")
        require(receipt["result"] == "PASS" and set(receipt["cases"]) == set(MODES)
                and len({case["vm"] for case in receipt["cases"].values()}) == 3,
                "Appliance did not complete three fresh VM cases")
        for mode, case in receipt["cases"].items():
            require(case["vm_removed"] and verify_case(root / "cases" / mode, mode) == case["proof_sha256"],
                    f"Host evidence or VM teardown differs: {mode}")
        controls = read(root / "negative-controls.json")
        require(set(controls) == {"changed_capture", "neighbour_citation", "missing_teardown"}, "Negative controls missing")
        return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        verify(args.archive)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, tarfile.TarError) as error:
        raise SystemExit(f"FAIL: {error}") from None
    print("PORTABLE DIAGNOSTIC EVIDENCE PASS · 12/12")
