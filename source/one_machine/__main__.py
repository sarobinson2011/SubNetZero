"""Run the pinned SubNetZero handoff from a fresh Ubuntu installation on one machine."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone


HANDOFF = "SubNetZero-Handoff.zip"
HANDOFF_SHA256 = "ef4ea62a9a5f23f0eab312da54a6e0510cfca65ea91d06ca06064da528a046a7"
HANDOFF_PASS = "SUBNETZERO HANDOFF BATCH PASS · 3/3"
GUEST_PROBE = r"""
import hashlib, json, os, platform, subprocess
from pathlib import Path

cpu = Path("/proc/cpuinfo").read_text().split()
flags = sorted({"vmx", "svm"}.intersection(cpu))
module_note = ""
if not Path("/dev/kvm").exists() and flags:
    module = "kvm_intel" if "vmx" in flags else "kvm_amd"
    probe = subprocess.run(("modprobe", module), capture_output=True, text=True, timeout=15)
    module_note = probe.stderr.strip()
try:
    os.close(os.open("/dev/kvm", os.O_RDWR))
    device_error = None
except OSError as exc:
    device_error = str(exc)
release = platform.freedesktop_os_release()
print(json.dumps({
    "hostname": platform.node(), "os": release["ID"], "version": release["VERSION_ID"],
    "boot_sha256": hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()).hexdigest(),
    "cpu_flags": flags, "kvm_open_error": device_error, "module_message": module_note,
}))
"""

# Ubuntu cloud images can take a moment to initialise snapd and generate the multipassd certificate.
GUEST_INSTALL = r"""
export PATH="/snap/bin:$PATH"
sudo -n snap wait system seed.loaded
sudo -n snap install multipass
for attempt in {1..30}; do
    if timeout 8 multipass list --format json >"$HOME/sz-initial.json" 2>"$HOME/sz-ready.log"; then
        multipass version
        exit 0
    fi
    if [[ $attempt == 12 ]] && grep -q 'multipass_root_cert' "$HOME/sz-ready.log"; then
        sudo -n snap restart multipass
    fi
    sleep 2
done
cat "$HOME/sz-ready.log" >&2
echo "The new Ubuntu guest's Multipass daemon did not become ready." >&2
exit 1
"""

GUEST_RUN = r"""
export PATH="/snap/bin:$PATH"
cd "$HOME"
printf '%s  %s\n' "$1" SubNetZero-Handoff.zip | sha256sum -c -
python3 -m zipfile -e SubNetZero-Handoff.zip handoff-kit
exec python3 -B handoff-kit/SubNetZero-Handoff/run.py </dev/null
"""


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_kit(work):
    with zipfile.ZipFile(Path(sys.argv[0])) as launcher:
        content = launcher.read(HANDOFF)
    require(hashlib.sha256(content).hexdigest() == HANDOFF_SHA256, "Embedded handoff ZIP checksum failed")
    kit = work / HANDOFF
    kit.write_bytes(content)
    with zipfile.ZipFile(kit) as package:
        package.extractall(work)
    sys.path.insert(0, str(work / "SubNetZero-Handoff"))
    import run as handoff
    sys.path.insert(0, str(handoff.extract_appliance(work)))
    import vm
    return kit, handoff, vm


def live_run(name, transcript):
    args = ("timeout", "--kill-after=10s", "4h", "multipass", "exec", name, "--",
            "bash", "-euc", GUEST_RUN, "subnetzero", HANDOFF_SHA256)
    with transcript.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
        try:
            with process.stdout as stream:
                for line in stream:
                    log.write(line)
                    log.flush()
                    if line.startswith(("Running disposable VM:", "PASS ")):
                        print(line.rstrip(), flush=True)
            return process.wait()
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()


def fetch_result(vm, name, status, evidence, log):
    lines = (evidence / "guest-run.log").read_text().splitlines()
    faults = [line for line in lines if line.startswith("FAIL:")]
    detail = faults[0] if faults else next((line.strip() for line in reversed(lines) if line.strip()), "no output")
    paths = [line.removeprefix("Evidence: ") for line in lines if line.startswith("Evidence: ")]
    hashes = [line.removeprefix("SHA-256: ") for line in lines if line.startswith("SHA-256: ")]
    if not paths:
        raise ValueError(f"Nested handoff returned no evidence path (exit {status}): {detail}")
    require(len(paths) == len(hashes) == 1, "Ambiguous handoff bundle or checksum")
    filename = Path(paths[0]).name
    require(re.fullmatch(r"subnetzero-handoff-[0-9a-f]{12}-evidence\.tar\.gz", filename)
            and re.fullmatch(r"[0-9a-f]{64}", hashes[0]), "Unexpected handoff evidence name or SHA-256")
    archive = evidence / "handoff-evidence.tar.gz"
    vm.mp("transfer", f"{name}:{filename}", str(archive), limit=240, log=log)
    require(vm.digest(archive) == hashes[0], "Transferred handoff evidence checksum failed")
    require(status == 0 and lines.count(HANDOFF_PASS) == 1, f"Nested handoff exited {status}: {detail}")
    return hashes[0]


def replay(handoff, work, evidence):
    exported = work / "exported"
    handoff.unpack(evidence / "handoff-evidence.tar.gz", exported)
    handoff.verify_inventory(exported)
    receipt = json.loads((exported / "receipt.json").read_text())
    require(receipt["result"] == "PASS", "Transferred handoff receipt did not pass")
    checks = receipt["checks"]
    cleanup = checks["clean handoff rehearsal"]
    appliance = exported / "appliance-evidence.tar.gz"
    require(handoff.digest(appliance) == cleanup["appliance_sha256"] ==
            checks["handoff failure controls"]["original_sha256"], "Appliance evidence digest differs across receipts")
    controls = json.loads((exported / "controls.json").read_text())
    require(set(controls) == {"changed_capture", "missing_receipt", "truncated_archive"}
            and all(row["exit_code"] == 1 and not row["stdout"].strip() for row in controls.values()),
            "Transferred handoff is missing a rejection control")
    result = handoff.offline(appliance)
    (evidence / "operator-review.log").write_text(result.stdout + result.stderr)
    require(result.returncode == 0, result.stderr.strip() or "Offline review failed on the original host")
    review = json.loads(result.stdout)
    require(review == checks["offline evidence review"] == json.loads((exported / "offline-review.json").read_text())
            and sorted(review["vms"].values()) == cleanup["removed_vms"],
            "Original host and fresh Ubuntu guest disagree on the evidence")
    return review


def run(work, home, token):
    kit, handoff, vm = load_kit(work)
    evidence = work / "evidence"
    evidence.mkdir()
    log = evidence / "multipass.log"
    name = f"sz-controller-{token}"
    destination = home / f"subnetzero-one-machine-{token}-evidence.tar.gz"
    receipt = {"result": "FAIL", "scope": "fresh Ubuntu controller VM on the same physical machine",
               "started_utc": datetime.now(timezone.utc).isoformat(), "original_host": platform.node(),
               "outer_vm": name, "handoff_kit_sha256": HANDOFF_SHA256, "errors": []}
    attempted = False
    stage = "host preflight"
    try:
        require(shutil.which("multipass"), "Multipass is unavailable on this host")
        require(name not in vm.instances(log), "Generated VM name already exists")
        host_boot = Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()
        receipt["host_boot_sha256"] = hashlib.sha256(host_boot).hexdigest()
        receipt["original_host_os"] = platform.freedesktop_os_release().get("PRETTY_NAME")
        nesting = {}
        for module in ("kvm_intel", "kvm_amd"):
            setting = Path("/sys/module") / module / "parameters/nested"
            try:
                nesting[module] = setting.read_text().strip().lower()
            except (FileNotFoundError, PermissionError):
                pass
        receipt["host_kvm_nesting"] = nesting
        require(not nesting or not all(value in ("n", "0") for value in nesting.values()),
                "The host kernel reports nested KVM is disabled")
        stage = "launch fresh Ubuntu controller"
        print(f"Launching {name} on this machine (2 vCPUs, 4G RAM, 24G virtual disk)", flush=True)
        attempted = True
        try:
            vm.mp("launch", "24.04", "--name", name, "--cpus", "2", "--memory", "4G", "--disk", "24G",
                  "--timeout", "600", limit=660, log=log)
        except vm.MultipassError as error:
            if "already exists" in str(error).lower():
                attempted = False
            raise
        info = json.loads(vm.mp("info", name, "--format", "json", log=log))
        dump(evidence / "controller-info.json", info)
        require(not info["info"][name].get("mounts"), "Fresh controller has a host directory mounted")

        stage = "nested virtualisation preflight"
        probe = json.loads(vm.mp("exec", name, "--", "sudo", "-n", "python3", "-c", GUEST_PROBE, log=log))
        receipt["controller"] = probe
        require((probe["os"], probe["version"]) == ("ubuntu", "24.04")
                and probe["boot_sha256"] != receipt["host_boot_sha256"], "Expected a separate Ubuntu 24.04 kernel boot")
        require(probe["kvm_open_error"] is None,
                f"Nested KVM is unavailable in the fresh Ubuntu VM: {probe['kvm_open_error']}")
        print("Fresh Ubuntu boot confirmed. Installing Multipass inside the controller.", flush=True)
        stage = "guest Multipass setup"
        vm.mp("exec", name, "--", "bash", "-ec", GUEST_INSTALL, limit=900, log=log)
        initial = json.loads(vm.mp("exec", name, "--", "/snap/bin/multipass", "list", "--format", "json", log=log))
        require(initial["list"] == [], "The new controller already lists an instance")
        stage = "pinned handoff in fresh Ubuntu"
        vm.mp("transfer", str(kit), f"{name}:{HANDOFF}", limit=120, log=log)
        status = live_run(name, evidence / "guest-run.log")
        receipt["handoff_evidence_sha256"] = fetch_result(vm, name, status, evidence, log)
        final = json.loads(vm.mp("exec", name, "--", "/snap/bin/multipass", "list", "--format", "json", log=log))
        dump(evidence / "controller-final-inventory.json", final)
        require(final["list"] == [], "Inner VM cleanup left an instance on the fresh controller")
    except (Exception, KeyboardInterrupt) as error:
        receipt["errors"].append(f"{stage}: {error or 'interrupted'}")
    finally:
        if attempted:
            try:
                vm.remove_instance(name, log)
                require(name not in vm.instances(log), f"Outer VM still listed: {name}")
                receipt["outer_vm_removed"] = True
            except (Exception, KeyboardInterrupt) as error:
                receipt["errors"].append(f"cleanup of {name}: {error or 'interrupted'}")
                receipt["outer_vm_removed"] = False

    if not receipt["errors"]:
        try:
            receipt["operator_replay"] = replay(handoff, work, evidence)
            receipt["result"] = "PASS"
        except (Exception, KeyboardInterrupt) as error:
            receipt["errors"].append(f"offline replay after teardown: {error or 'interrupted'}")
    try:
        handoff.bundle(evidence, work, destination, receipt)
    except (Exception, KeyboardInterrupt) as error:
        retained = home / destination.name.removesuffix(".tar.gz")
        evidence.rename(retained)
        raise ValueError(f"Cannot seal the evidence bundle: {error}. Evidence retained in {retained}") from error
    print(f"Evidence: {destination}\nSHA-256: {vm.digest(destination)}", flush=True)
    if receipt["errors"]:
        raise ValueError(" | ".join(receipt["errors"]))
    print("ONE-MACHINE CLEAN UBUNTU PASS · 3/3 (offline diagnoses 12/12)", flush=True)


def interrupted(signum, frame):
    raise KeyboardInterrupt(signal.Signals(signum).name)


if __name__ == "__main__":
    try:
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGHUP, interrupted)
        os.umask(0o077)
        home = Path.home().resolve()
        with tempfile.TemporaryDirectory(prefix="subnetzero-local-host-", dir=home) as temporary:
            run(Path(temporary), home, secrets.token_hex(6))
    except (Exception, KeyboardInterrupt) as error:
        raise SystemExit(f"FAIL: {error or 'interrupted'}") from None
