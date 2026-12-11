"""Use the private SubNetZero release from its ZIP file."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

VERSION = "0.0.0"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(name):
    path = PurePosixPath(name)
    return bool(path.parts) and not path.is_absolute() and ".." not in path.parts and str(path) == name


def archive_files(archive, prefix=""):
    files = {}
    for entry in archive.infolist():
        if entry.is_dir():
            continue
        name = entry.filename.removeprefix(prefix)
        require(entry.filename.startswith(prefix) and safe_name(name) and name not in files
                and not stat.S_ISLNK(entry.external_attr >> 16), f"Unexpected ZIP entry: {entry.filename}")
        files[name] = archive.read(entry)
    return files


def check_sources(files, directory, payload, prefix=""):
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        inner = archive_files(archive, prefix)
    exported = {path.removeprefix(directory): data for path, data in files.items() if path.startswith(directory)}
    require(exported == inner, f"Editable source differs from the qualified payload in {directory}")
    return inner


def check_package(path):
    with zipfile.ZipFile(path) as package:
        files = archive_files(package)
    expected = {}
    for line in files["SHA256SUMS"].decode().splitlines():
        checksum, separator, name = line.partition("  ")
        require(separator and re.fullmatch(r"[0-9a-f]{64}", checksum) and name not in expected,
                f"Malformed or duplicate checksum entry: {name}")
        expected[name] = checksum
    require(set(expected) == set(files) - {"SHA256SUMS"}, "Release checksum coverage differs")
    for name, check in expected.items():
        require(sha(files[name]) == check, f"Release checksum failed: {name}")
    meta = json.loads(files["RELEASE.json"])
    source = json.loads(files["SOURCE.json"])
    require(meta["version"] == VERSION and meta["tag"] == source["tag"] == f"v{VERSION}", "Release tag differs")
    launcher = files[meta["launcher"]["file"]]
    require(sha(launcher) == meta["launcher"]["sha256"], "Qualified launcher checksum differs")
    one = check_sources(files, "source/one_machine/", launcher)
    handoff = one["SubNetZero-Handoff.zip"]
    require(sha(handoff) == meta["handoff_sha256"], "Qualified handoff checksum differs")
    kit = check_sources(files, "source/handoff/", handoff, "SubNetZero-Handoff/")
    appliance = kit["SubNetZero-Appliance-v3.zip"]
    require(sha(appliance) == meta["appliance_sha256"], "Qualified appliance checksum differs")
    check_sources(files, "source/appliance/", appliance, "SubNetZero-Appliance/")
    print(f"SubNetZero {meta['tag']} package verified · source commit {source['commit']}", flush=True)
    return files, meta


def review_bundle(files, meta, archive, expected, work):
    snapshot = work / "one-machine.tar.gz"
    digest = hashlib.sha256()
    with archive.open("rb") as stream, snapshot.open("xb") as copy:
        while block := stream.read(1024 * 1024):
            digest.update(block)
            copy.write(block)
    actual = digest.hexdigest()
    require(actual == expected, f"Evidence SHA-256 mismatch: {archive}")
    # Only the qualified verifier code from this release is imported.
    for name, data in files.items():
        if name.startswith("source/handoff/") or name == "source/one_machine/__main__.py":
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    sys.path.insert(0, str(work / "source/handoff"))
    import run as handoff
    replay = runpy.run_path(str(work / "source/one_machine/__main__.py"))["replay"]

    outer = work / "outer"
    handoff.unpack(snapshot, outer)
    handoff.verify_inventory(outer)
    receipt = json.loads((outer / "receipt.json").read_bytes())
    require(receipt["result"] == "PASS" and receipt["errors"] == [] and receipt["outer_vm_removed"] is True,
            "Clean Ubuntu result or outer VM teardown differed")
    require(receipt["handoff_kit_sha256"] == meta["handoff_sha256"], "Live run used a different handoff kit")
    guest = receipt["controller"]
    require((guest["os"], guest["version"]) == ("ubuntu", "24.04") and guest["kvm_open_error"] is None
            and guest["boot_sha256"] != receipt["host_boot_sha256"], "Fresh Ubuntu controller receipt differed")
    inventory = json.loads((outer / "controller-final-inventory.json").read_bytes())
    require(inventory["list"] == [], "Controller final inventory still contains a VM")
    handoff_archive = outer / "handoff-evidence.tar.gz"
    require(handoff.digest(handoff_archive) == receipt["handoff_evidence_sha256"], "Transferred handoff digest differs")
    replay_files = work / "replay"
    replay_files.mkdir()
    (replay_files / handoff_archive.name).hardlink_to(handoff_archive)
    report = replay(handoff, work, replay_files)
    require(report == receipt["operator_replay"] and report["diagnostic"]["score"] == 12
            and report["diagnostic_reject"]["score"] == 11, "Replayed score differs from the operator receipt")
    rejected = report["diagnostic_reject"]["rejected_citations"]
    accepted = meta["qualification"]["clean_ubuntu"]
    if actual == accepted["sha256"]:
        require(receipt["outer_vm"] == accepted["controller"] and rejected == accepted["rejected_citation"],
                "Replayed result differs from the v0 qualification record")
    print(f"OFFLINE EVIDENCE PASS · 12/12 · rejected case-01 {rejected['case-01']}")
    print(f"Evidence SHA-256: {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"SubNetZero {VERSION}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("verify", help="verify release checksums and editable sources (default)")
    sub.add_parser("run", help="run the qualified headless launcher")
    review = sub.add_parser("review", help="verify and replay a one-machine evidence archive offline")
    review.add_argument("archive", nargs="?", type=Path, help="defaults to the accepted bundle in your home directory")
    review.add_argument("--sha256", help="use the SHA-256 printed by a different run")
    args = parser.parse_args()
    archive = Path(sys.argv[0]).resolve()
    require(zipfile.is_zipfile(archive), "Invoke this command as python3 SubNetZero-v0.0.0.zip")
    files, meta = check_package(archive)
    if args.command in (None, "verify"):
        return
    with tempfile.TemporaryDirectory(prefix="subnetzero-v0-") as directory:
        work = Path(directory)
        if args.command == "run":
            # Execute the exact qualifying ZIP application in this process so signals reach its cleanup handler.
            launcher = work / "SubNetZero-One-Machine.pyz"
            launcher.write_bytes(files[meta["launcher"]["file"]])
            sys.argv = [str(launcher)]
            runpy.run_path(str(launcher), run_name="__main__")
        else:
            accepted = meta["qualification"]["clean_ubuntu"]
            expected = args.sha256.lower() if args.sha256 else accepted["sha256"]
            require(re.fullmatch(r"[0-9a-f]{64}", expected), "Expected a 64-character SHA-256 digest")
            review_bundle(files, meta, args.archive or Path.home() / accepted["file"], expected, work)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, EOFError, zipfile.BadZipFile, tarfile.TarError,
            subprocess.SubprocessError) as error:
        raise SystemExit(f"FAIL: {error}") from None
