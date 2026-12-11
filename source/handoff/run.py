"""Run the three-slice SubNetZero handoff rehearsal."""
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile

from review import APPLIANCE_HASH, ERRORS, KIT, digest, extract_appliance, require, unpack, verify_inventory

CAPTURE = "cases/diagnostic/output/diagnostic/shared-cases/case-01/shared.pcap"


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def collect(appliance, workspace, home, evidence):
    log = evidence / "appliance.log"
    with log.open("w", encoding="utf-8") as output:
        with subprocess.Popen(
            (sys.executable, "-B", str(appliance / "appliance.py")), cwd=workspace,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace",
        ) as process:
            for line in process.stdout:
                output.write(line)
                output.flush()
                if not line.startswith(("Evidence:", "SHA-256:", "PORTABLE DIAGNOSTIC APPLIANCE PASS")):
                    print(line, end="", flush=True)
        status = process.returncode
    lines = log.read_text().splitlines()
    paths = [Path(line.removeprefix("Evidence: ")) for line in lines if line.startswith("Evidence: ")]
    errors = [line for line in lines if line.startswith("FAIL:")]
    require(len(paths) == 1, errors[0] if errors else f"Appliance produced no unambiguous evidence path (exit {status})")
    source = paths[0]
    require(source.parent == home and re.fullmatch(r"subnetzero-appliance-[0-9a-f]{12}-evidence\.tar\.gz", source.name)
            and source.is_file() and not source.is_symlink(), f"Unexpected appliance evidence path: {source}")
    archive = evidence / "appliance-evidence.tar.gz"
    source.rename(archive)
    checksums = [line.removeprefix("SHA-256: ") for line in lines if line.startswith("SHA-256: ")]
    require(checksums == [digest(archive)], "Appliance archive differs from its reported SHA-256")
    require(status == 0 and lines[-1] == "PORTABLE DIAGNOSTIC APPLIANCE PASS · 12/12",
            errors[0] if errors else f"Appliance exited {status} without a 12/12 PASS")
    return archive, checksums[0]


def check_inventory(archive, output):
    with tarfile.open(archive, "r:gz") as package:
        receipt = json.load(package.extractfile("receipt.json"))
    names = {case["vm"] for case in receipt["cases"].values()}
    require(len(names) == 3, "Expected three distinct disposable VM names")
    result = subprocess.run(("multipass", "list", "--format", "json"), timeout=60,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    output.write_text(result.stdout + result.stderr, encoding="utf-8")
    require(result.returncode == 0, f"Final Multipass inventory failed (exit {result.returncode})")
    remaining = names.intersection(row["name"] for row in json.loads(result.stdout)["list"])
    require(not remaining, f"Disposable VMs still present: {sorted(remaining)}")
    return sorted(names)


def offline(archive):
    return subprocess.run((sys.executable, "-B", str(KIT / "review.py"), str(archive)),
                          env={"PATH": "", "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180)


def altered_copy(source, destination, control):
    if control == "truncated_archive":
        with source.open("rb") as data, destination.open("wb") as output:
            output.write(data.read(1024))
        return
    with tarfile.open(source, "r:gz") as original, tarfile.open(destination, "x:gz") as changed:
        for member in original:
            if control == "missing_receipt" and member.name == "receipt.json":
                continue
            with original.extractfile(member) as content:
                if control == "changed_capture" and member.name == CAPTURE:
                    payload = content.read() + b"subnetzero handoff checksum control"
                    member.size = len(payload)
                    changed.addfile(member, io.BytesIO(payload))
                else:
                    changed.addfile(member, content)


def check_controls(source, checksum, workspace, report):
    outcomes = {}
    for control, reason in {
        "changed_capture": f"Evidence checksum mismatch: {CAPTURE}",
        "missing_receipt": "Missing appliance receipt: receipt.json",
        "truncated_archive": "Unreadable or truncated evidence archive:",
    }.items():
        copy = workspace / f"{control}.tar.gz"
        altered_copy(source, copy, control)
        require(digest(copy) != checksum, f"{control}: negative control did not change the archive")
        result = offline(copy)
        copy.unlink()
        outcomes[control] = {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        dump(report, outcomes)
        require(result.returncode == 1 and result.stderr.startswith(f"FAIL: {reason}")
                and not result.stdout.strip(), f"{control}: wrong offline rejection")
        print(f"PASS {control} rejected", flush=True)
    require(digest(source) == checksum, "Original appliance archive changed during controls")


def bundle(evidence, workspace, destination, receipt):
    dump(evidence / "receipt.json", receipt)
    paths = sorted(path for path in evidence.iterdir() if path.is_file())
    manifest = evidence / "SHA256SUMS"
    manifest.write_text("".join(f"{digest(path)}  {path.name}\n" for path in paths), encoding="utf-8")
    archive = workspace / "final.tar.gz"
    with tarfile.open(archive, "x:gz") as package:
        for path in (*paths, manifest):
            package.add(path, arcname=path.name, recursive=False)
    check = workspace / "final-check"
    unpack(archive, check)
    verify_inventory(check)
    archive.rename(destination)


def main():
    home = Path.home().resolve()
    destination = home / f"subnetzero-handoff-{secrets.token_hex(6)}-evidence.tar.gz"
    receipt = {"result": "FAIL", "started_utc": datetime.now(timezone.utc).isoformat(),
               "appliance_kit_sha256": APPLIANCE_HASH, "checks": {}}
    stage = "clean handoff rehearsal"
    with tempfile.TemporaryDirectory(prefix="subnetzero-handoff-", dir=home) as directory:
        workspace = Path(directory)
        evidence = workspace / "evidence"
        evidence.mkdir()
        try:
            appliance = extract_appliance(workspace)
            require(shutil.which("multipass"), "Multipass is unavailable on this host")
            archive, checksum = collect(appliance, workspace, home, evidence)
            receipt["checks"][stage] = {"appliance_sha256": checksum,
                                        "removed_vms": check_inventory(archive, evidence / "multipass-final.log")}
            print("PASS clean handoff and final VM inventory", flush=True)

            stage = "offline evidence review"
            result = offline(archive)
            (evidence / "offline-review.log").write_text(result.stdout + result.stderr, encoding="utf-8")
            require(result.returncode == 0, result.stderr.strip() or "Offline reviewer returned a failure")
            report = json.loads(result.stdout)
            require(sorted(report["vms"].values()) == receipt["checks"]["clean handoff rehearsal"]["removed_vms"],
                    "Offline VM names differ from the checked host inventory")
            dump(evidence / "offline-review.json", report)
            receipt["checks"][stage] = report
            citation = report["diagnostic_reject"]["rejected_citations"]["case-01"]
            print(f"PASS offline review · 12/12 · rejected case-01 {citation}", flush=True)

            stage = "handoff failure controls"
            check_controls(archive, checksum, workspace, evidence / "controls.json")
            receipt["checks"][stage] = {"negative_controls": 3, "original_sha256": checksum}
            receipt["result"] = "PASS"
        except (*ERRORS, subprocess.SubprocessError, KeyboardInterrupt) as error:
            receipt["error"] = {"stage": stage, "detail": str(error) or "Interrupted"}
        try:
            bundle(evidence, workspace, destination, receipt)
        except ERRORS as error:
            # Keep unbundled evidence if writing or checking the final archive itself fails.
            retained = home / destination.name.removesuffix(".tar.gz")
            evidence.rename(retained)
            print(f"Retained evidence directory: {retained}", file=sys.stderr)
            raise SystemExit(f"FAIL: evidence packaging: {error}") from None
    print(f"Evidence: {destination}\nSHA-256: {digest(destination)}", flush=True)
    if receipt["result"] == "FAIL":
        error = receipt["error"]
        raise SystemExit(f"FAIL: {error['stage']}: {error['detail']}")
    print("SUBNETZERO HANDOFF BATCH PASS · 3/3", flush=True)


if __name__ == "__main__":
    main()
