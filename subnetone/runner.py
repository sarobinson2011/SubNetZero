"""Launch one isolated Ubuntu controller and replay its private evidence."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile

import preflight
import background

ZERO = "SubNetZero-v0.0.0.zip"
ZERO_SHA = "301dae012c3c6df253473397d8f61fa0963ebf4c63aac1e9b5a6e35f03e55d8a"
ZERO_COMMIT = "ed3fa8cde6f1e54a7b302d79457d428e20157467"
LAB = re.compile(r"[a-z][a-z0-9-]{0,24}")
RUN = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
MARKER = "/etc/subnetone-owner"
PATHS = {
    "guest host to HTTP denied": "PASS host cannot connect directly to 172.28.231.10:8080 (",
    "guest host to PostgreSQL denied": "PASS host cannot connect directly to 172.28.232.20:5432 (",
    "DMZ control to web permitted": "PASS DMZ-only control reaches web",
    "DMZ control to backend denied": "PASS DMZ-only control cannot reach the database port (",
    "observer HTTP and web SQL permitted": "PASS Observer HTTP -> web -> database",
    "observer SQL rejected by PostgreSQL": "PASS Observer on B reaches PostgreSQL and is explicitly refused by pg_hba.conf",
    "service forwarding disabled": "PASS no service has an IPv4 default route, IPv4 forwarding or IPv6 enabled",
    "unpublished ports": "PASS preflight: three stopped lab containers, no published ports or host routes",
    "isolated DMZ bridge": "PASS br-vn-dmz: internal, isolated, no host bridge address (172.28.231.0/24)",
    "isolated backend bridge": "PASS br-vn-db: internal, isolated, no host bridge address (172.28.232.0/24)",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dump(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class Kit:
    def __init__(self, archive, expected, work):
        require(digest(archive) == expected, "SubNetOne package SHA-256 differs from the supplied pin")
        self.package = {"filename": archive.name, "sha256": expected}
        with zipfile.ZipFile(archive) as one:
            source = json.loads(one.read("SOURCE.json"))
            require(source["baseline_commit"] == ZERO_COMMIT and re.fullmatch("[0-9a-f]{40}", source["commit"]), "Bad provenance")
            self.package.update(source)
            zero = work / ZERO
            zero.write_bytes(one.read(ZERO))
        require(digest(zero) == ZERO_SHA, "Embedded SubNetZero package differs")
        with zipfile.ZipFile(zero) as baseline:
            baseline.extractall(work / "zero")
        tree = work / "zero"
        check = module("release_zero", tree / "__main__.py")
        check.check_package(zero)
        self.handoff_zip = tree / "source/one_machine/SubNetZero-Handoff.zip"
        sys.path.insert(0, str(tree / "source/handoff"))
        import run
        import review
        self.handoff = run
        self.review = review
        self.outer = module("baseline_outer", tree / "source/one_machine/__main__.py")
        self.appliance = tree / "source/appliance"
        self.vm = module("baseline_vm", self.appliance / "vm.py")


def identity(lab, run):
    require(LAB.fullmatch(lab) and RUN.fullmatch(run), "Invalid lab or run ID. Use lower-case letters, digits and hyphens")
    # Reuse the name on a sequential repeat so a stale controller causes a visible collision.
    return {"lab": lab, "run": run, "controller": "sno-" + lab}


def inspect_live_evidence(kit, handoff_archive, work):
    exported = work / "handoff"
    kit.handoff.unpack(handoff_archive, exported)
    kit.handoff.verify_inventory(exported)
    envelope = read(exported / "receipt.json")
    require(envelope["result"] == "PASS", "Nested handoff failed")
    appliance = exported / "appliance-evidence.tar.gz"
    checksum = digest(appliance)
    checks = envelope["checks"]
    require(checks["clean handoff rehearsal"]["appliance_sha256"] == checksum ==
            checks["handoff failure controls"]["original_sha256"], "Nested binding mismatch")
    raw = work / "appliance"
    report = kit.review.inspect(appliance, raw, kit.appliance)
    require(report == checks["offline evidence review"] == read(exported / "offline-review.json") and
            sorted(report["vms"].values()) == checks["clean handoff rehearsal"]["removed_vms"], "Nested replay mismatch")
    normal = raw / "cases/normal/output"
    lines = (normal / "startup.log").read_text().splitlines()
    observed = {}
    for label, prefix in PATHS.items():
        matches = [line for line in lines if line.startswith(prefix)]
        require(matches, f"Absent isolation observation: {label}")
        observed[label] = {"expected": prefix, "observed": matches[0]}
    [run_output] = normal.glob("run.*/status.jsonl")
    status = [json.loads(line) for line in run_output.read_text().splitlines() if line.strip()]
    require({row["Service"] for row in status} >= {"web", "db", "observer"}, "Missing service status")
    ports = {}
    for row in status:
        if row["Service"] in {"web", "db", "observer"}:
            publishers = row["Publishers"] or []
            require(not any(p.get("PublishedPort") for p in publishers), f"Published service: {row['Service']}")
            ports[row["Service"]] = publishers
    packets = (run_output.parent / "packets.txt").read_text(errors="replace")
    require("GET /items HTTP/1.1" in packets and "SELECT id, label FROM lab_items ORDER BY id" in packets,
            "Missing HTTP or SQL in the recorded capture decode")

    # The baseline verifier reconstructs the valid verdict, checks the submitted
    # verdict differs only by one added reference and decodes that cited frame.
    clean = report["diagnostic"]
    rejected = report["diagnostic_reject"]
    require(clean == {"score": 12, "total": 12, "rejected_citations": {}},
            "Clean diagnostic replay did not reproduce all 12 diagnoses")
    require(rejected["score"] == 11 and rejected["total"] == 12
            and set(rejected["rejected_citations"]) == {"case-01"},
            "Expected exactly one rejected neighbouring-flow citation for case-01")
    reference = rejected["rejected_citations"]["case-01"]
    capture = raw / "cases/diagnostic-reject/output/diagnostic/shared-cases/case-01/shared.pcap"
    return {"diagnoses": report, "isolation": observed, "publishers": ports,
            "citation_control": {"citation": f"case-01 {reference}", "case": "case-01",
                                 "packet": int(reference.split(":")[1]),
                                 "accepted": False, "reason": "outside target flow",
                                 "capture_sha256": digest(capture)},
            "managed_networks": {"scope_by_mode": report["vms"], "steve-vn-dmz": "172.28.231.0/24",
                                 "steve-vn-internal": "172.28.232.0/24"}}


def validate_inventory(before, after):
    require(not after["errors"], "Post-teardown inventory failed: " + str(after["errors"]))
    require(before["instances"] == after["instances"], "Before and after VM inventories differ")
    require(before["networks"] == after["networks"], "Before and after network inventories differ")
    def docker_networks(snapshot):
        return {key: value["networks"] for key, value in snapshot["raw"].items() if key.endswith("/docker.sock")}
    require(docker_networks(before) == docker_networks(after), "Docker network identities or ranges changed during the run")


def verify(kit, bundle, expected, work):
    require(digest(bundle) == expected, "Receipt bundle digest mismatch")
    unpacked = work / "receipt"
    kit.handoff.unpack(bundle, unpacked)
    kit.handoff.verify_inventory(unpacked)
    receipt = read(unpacked / "receipt.json")
    require(receipt["package"] == kit.package, "Package binding differs")
    ident = identity(receipt["lab"], receipt["run"])
    require(receipt["controller"] == ident["controller"], "Lab/controller identity differs")
    require(bundle.name == ident["run"] + "-evidence.tar.gz", "Outer receipt filename and run differ")
    before = read(unpacked / "preflight.json")
    after = read(unpacked / "after.json")
    require(not before["errors"] and receipt["controller"] not in before["instances"], "Preflight did not pass")
    validate_inventory(before, after)
    require(receipt["result"] == "PASS" and receipt["errors"] == [] and receipt["created"] ==
            [ident["controller"]] == receipt["removed"], "Incomplete owned lifecycle")
    require(receipt["owner"] == read(unpacked / "ownership.json")["verified_before_delete"] and
            receipt["owner"].startswith(receipt["lab"] + "/" + receipt["run"] + "/"), "Ownership token differs")
    probe = read(unpacked / "guest.json")
    require(probe["os"] == "ubuntu" and probe["version"] == "24.04" and probe["kvm_open_error"] is None
            and probe["boot_sha256"] != receipt["host_boot_sha256"] and probe["hostname"] == ident["controller"],
            "Fresh Ubuntu controller evidence differs")
    require(not read(unpacked / "controller.json")["info"][ident["controller"]]["mounts"] and
            read(unpacked / "nested-before.json")["list"] == read(unpacked / "nested-after.json")["list"] == [],
            "Nested inventories or host mounts differ")
    archive = unpacked / "handoff-evidence.tar.gz"
    require(digest(archive) == receipt["handoff_sha256"], "Handoff digest mismatch")
    findings = inspect_live_evidence(kit, archive, work)
    require(findings == receipt["observations"], "Independent offline observations differ")
    return {"lab": receipt["lab"], "run": receipt["run"], "sha256": expected, "diagnoses": 12,
            "rejected": findings["citation_control"]["citation"]}


def execute_run(kit, lab, run_id, directory):
    ident = identity(lab, run_id)
    name = ident["controller"]
    directory.mkdir(mode=0o700, exist_ok=False)
    evidence = directory / "observations"
    evidence.mkdir()
    log = evidence / "multipass.log"
    owner = lab + "/" + run_id + "/" + secrets.token_hex(24)
    receipt = {**ident, "package": kit.package, "output_directory": str(directory), "owner": owner,
               "started_utc": datetime.now(timezone.utc).isoformat(), "result": "FAIL",
               "created": [], "removed": [], "errors": []}
    before = preflight.collect(name, directory)
    dump(evidence / "preflight.json", before)
    if before["errors"]:
        raise ValueError("Preflight blocked before provisioning: " + " | ".join(before["errors"]))
    receipt["host_boot_sha256"] = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()).hexdigest()
    args = kit.vm
    def guest(*command, limit=60):
        return args.mp("exec", name, "--", *command, limit=limit, log=log)
    def verify_owner():
        actual = guest("cat", MARKER).strip()
        require(actual == owner, f"Ownership unconfirmed for {name}. Inspect the named VM before cleanup")
        return actual

    attempted = False
    with tempfile.TemporaryDirectory(prefix="subnetone-stage-", dir=directory) as temp:
        staging = Path(temp)
        config = staging / "owner.yaml"
        config.write_text("#cloud-config\nwrite_files:\n  - path: " + MARKER + "\n    permissions: '0444'\n    content: " + owner + "\n")
        try:
            attempted = True
            args.mp("launch", "24.04", "--name", name, "--cpus", "2", "--memory", "4G", "--disk", "24G",
                    "--cloud-init", str(config), "--timeout", "600", limit=660, log=log)
            verify_owner()
            receipt["created"].append(name)
            info = json.loads(args.mp("info", name, "--format", "json", log=log))
            dump(evidence / "controller.json", info)
            require(not info["info"][name].get("mounts"), "Controller has host mounts")
            probe = json.loads(guest("sudo", "-n", "python3", "-c", kit.outer.GUEST_PROBE))
            dump(evidence / "guest.json", probe)
            require(probe["os"] == "ubuntu" and probe["version"] == "24.04" and probe["kvm_open_error"] is None
                    and probe["boot_sha256"] != receipt["host_boot_sha256"], "Fresh controller or nested KVM prerequisite failed")
            guest("bash", "-ec", kit.outer.GUEST_INSTALL, limit=900)
            def nested_inventory(label):
                rows = json.loads(guest("/snap/bin/multipass", "list", "--format", "json"))
                dump(evidence / label, rows)
                require(rows["list"] == [], f"Unexpected nested VM in {label}")
            nested_inventory("nested-before.json")
            transfer = staging / kit.handoff_zip.name
            shutil.copyfile(kit.handoff_zip, transfer)
            args.mp("transfer", str(transfer), f"{name}:{transfer.name}", log=log, limit=120)
            status = kit.outer.live_run(name, evidence / "guest-run.log")
            receipt["handoff_sha256"] = kit.outer.fetch_result(args, name, status, evidence, log)
            nested_inventory("nested-after.json")
        except (Exception, KeyboardInterrupt) as error:
            receipt["errors"].append(str(error) or "Interrupted")
        finally:
            if attempted:
                try:
                    if name in args.instances(log):
                        actual = verify_owner()
                        dump(evidence / "ownership.json", {"verified_before_delete": actual})
                        args.remove_instance(name, log)
                        require(name not in args.instances(log), f"{name} remains after scoped delete")
                        receipt["removed"].append(name)
                except (Exception, KeyboardInterrupt) as error:
                    receipt["errors"].append("Cleanup: " + str(error))
        try:
            after = preflight.inventory()
            dump(evidence / "after.json", after)
            validate_inventory(before, after)
            require(receipt["created"] == [name] == receipt["removed"], "Owned lifecycle incomplete")
            if not receipt["errors"]:
                receipt["observations"] = inspect_live_evidence(kit, evidence / "handoff-evidence.tar.gz", staging)
                receipt["result"] = "PASS"
        except (Exception, KeyboardInterrupt) as error:
            receipt["errors"].append(str(error))
        bundle = directory / (run_id + "-evidence.tar.gz")
        kit.handoff.bundle(evidence, staging, bundle, receipt)
    checksum = digest(bundle)
    (directory / "SHA256SUMS").write_text(f"{checksum}  {bundle.name}\n")
    require(not receipt["errors"], f"Run failed; evidence at {bundle}: " + " | ".join(receipt["errors"]))
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        verify(kit, bundle, checksum, Path(temp))
    return bundle, checksum


@contextmanager
def host_lock():
    # Lock the home directory inode itself. No reusable file can be unlinked and recreated under a held lock.
    fd = os.open(Path.home(), os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def main(archive):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha256", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    for name in ("preflight", "run", "pair", "start-pair", "_worker"):
        part = sub.add_parser(name)
        part.add_argument("--lab", required=True)
        part.add_argument("--run-id", required=True)
        part.add_argument("--output", required=True, type=Path)
    replay = sub.add_parser("review")
    replay.add_argument("bundle", type=Path)
    replay.add_argument("--digest", required=True)
    opts = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="subnetone-kit-") as tmp:
        work = Path(tmp)
        kit = Kit(archive, opts.sha256, work)
        if opts.command == "check":
            print(json.dumps(kit.package, sort_keys=True))
            return
        if opts.command == "review":
            print(json.dumps(verify(kit, opts.bundle, opts.digest, work), sort_keys=True))
            return
        ident = identity(opts.lab, opts.run_id)
        dest = opts.output.resolve()
        if opts.command == "preflight":
            facts = preflight.collect(ident["controller"], dest)
            print(json.dumps(facts, indent=2))
            require(not facts["errors"], "Preflight blocked before provisioning")
            return
        require(dest.is_relative_to(Path.home().resolve()), "Choose an output under your home for Multipass snap access")
        if opts.command == "_worker":
            raise SystemExit(background.worker(archive, opts.sha256, opts.lab, opts.run_id, dest))
        if opts.command == "start-pair":
            identity(opts.lab, opts.run_id + "-a")
            identity(opts.lab, opts.run_id + "-b")
            background.start(archive, opts.sha256, opts.lab, opts.run_id, dest)
            return
        require(not dest.exists(), f"Choose an unused output directory: {dest}")
        with host_lock():
            if opts.command == "run":
                bundle, checksum = execute_run(kit, opts.lab, opts.run_id, dest)
                print(f"{checksum}  {bundle}")
                return
            runs = [opts.run_id + suffix for suffix in ("-a", "-b")]
            for run_id in runs:
                identity(opts.lab, run_id)
            dest.mkdir(mode=0o700)
            results = [execute_run(kit, opts.lab, run_id, dest / run_id) for run_id in runs]
            for bundle, checksum in results:
                require(digest(bundle) == checksum, f"Sequential run changed {bundle}")
            (dest / "SHA256SUMS").write_text("".join(f"{checksum}  {bundle.relative_to(dest)}\n" for bundle, checksum in results))
            print(f"Two sequential runs complete. Digests: {dest / 'SHA256SUMS'}")
