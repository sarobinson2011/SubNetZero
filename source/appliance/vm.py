#!/usr/bin/env python3
"""Run the qualified SubNetZero lifecycle in one disposable Multipass VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import signal
import subprocess
import tarfile
import tempfile
import threading
import time

KIT = Path(__file__).resolve().parent
HEX = re.compile(r"[0-9a-f]{64}")
EXPECTED_ERROR = "CAPTURE_DURATION must be between 5 and 120"


class MultipassError(ValueError):
    pass


class Terminated(KeyboardInterrupt):
    pass


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def mp(*args, limit=60, log=None):
    result = subprocess.run(("multipass", *args), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=limit)
    if log is not None:
        with log.open("a") as output:
            print("$ multipass", *args, file=output)
            output.write(result.stdout)
    if result.returncode:
        detail = result.stdout.strip().splitlines()
        raise MultipassError(f"multipass {args[0]} failed ({result.returncode}): "
                             + (detail[-1] if detail else "no output"))
    return result.stdout


def instances(log):
    return {row["name"]: row["state"] for row in json.loads(mp("list", "--format", "json", log=log))["list"]}


def remove_instance(name, log):
    state = instances(log).get(name)
    if state is None:
        return
    help_text = mp("help", "delete", log=log)
    if state.casefold() not in {"stopped", "deleted"}:
        mp("stop", name, limit=120, log=log)
    flags = []
    if "--purge" in help_text:
        flags.append("--purge")
    if "--force" in help_text:
        flags.append("--force")
    require(flags, "Multipass has no supported non-interactive individual delete option")
    mp("delete", *flags, name, limit=120, log=log)
    require(name not in instances(log), "VM is still listed after scoped deletion")


def verify_guest(archive, staging):
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        names = set()
        for member in members:
            parsed = PurePosixPath(member.name)
            require(str(parsed) == member.name.rstrip("/") and not parsed.is_absolute()
                    and parsed.parts and parsed.parts[0] == "output" and ".." not in parsed.parts
                    and (member.isfile() or member.isdir()) and str(parsed) not in names,
                    f"Unsafe or duplicate guest archive entry: {member.name}")
            names.add(str(parsed))
        package.extractall(staging, members=members, filter="data")
    expected = set()
    manifest = staging / "output/SHA256SUMS"
    require(manifest.is_file(), "Guest evidence has no checksum manifest")
    for line in manifest.read_text().splitlines():
        checksum, relative = line.split("  ", 1)
        parsed = PurePosixPath(relative)
        require(relative in names and parsed.parts[0] == "output" and relative not in expected
                and HEX.fullmatch(checksum) and digest(staging / relative) == checksum,
                f"Guest checksum failed for {relative}")
        expected.add(relative)
    actual = {str(file.relative_to(staging)) for file in (staging / "output").rglob("*") if file.is_file()}
    require(expected == actual - {"output/SHA256SUMS"}, "Guest checksum manifest has incomplete coverage")
    return staging / "output"


def gate_guest(output):
    require((output / "guest-exit-code").read_text().strip() == "0"
            and (output / "result.txt").read_text().strip() == "GUEST HEADLESS LIFECYCLE PASS",
            "Guest did not record a complete lifecycle pass")
    captures = list(output.glob("run-*/capture.pcap")) + list(output.glob("run.*/capture.pcap"))
    require(len(captures) == 1 and captures[0].stat().st_size > 24, "Guest capture is missing or empty")
    expected, relative = (output / "capture-after-teardown.sha256").read_text().strip().split("  ", 1)
    require(output.parent / relative == captures[0] and digest(captures[0]) == expected,
            "Capture hash differs from the post-teardown receipt")
    return expected


def gate_injected_failure(output, guest_error):
    require(guest_error is not None and (output / "guest-exit-code").read_text().strip() == "3"
            and (output / "result.txt").read_text().strip() == "GUEST EXPECTED CAPTURE FAILURE VERIFIED",
            "Guest did not report the expected non-zero capture failure")
    startup = (output / "startup.log").read_text()
    require("PASS preflight" in startup and "PASS Observer HTTP -> web -> database" in startup,
            "Startup and isolation did not pass before the injected failure")
    logs = list(output.glob("run.*/capture.log"))
    require(len(logs) == 1 and any(line.endswith(EXPECTED_ERROR) for line in logs[0].read_text().splitlines()),
            "Capture log does not contain the expected invalid-duration diagnostic")
    require("CAPTURE_DURATION=0" in (output / "fault.env").read_text().splitlines(),
            "Missing the recorded invalid-duration input")
    require("PASS: guest lab containers, networks and bridges removed" in (output / "teardown.log").read_text(),
            "Guest teardown proof is missing")
    require(not list(output.glob("run.*/capture.pcap")), "Capture unexpectedly completed despite invalid duration")


def gate_interruption(output):
    require((output / "guest-exit-code").read_text().strip() == "0"
            and (output / "result.txt").read_text().strip() == "GUEST INTERRUPTION CLEANUP VERIFIED"
            and (output / "checkpoint.txt").read_text().strip() == "PASS: guest ready before stall",
            "Guest checkpoint or interruption cleanup proof is missing")
    require("PASS Observer HTTP -> web -> database" in (output / "startup.log").read_text()
            and "PASS: guest lab containers, networks and bridges removed" in (output / "teardown.log").read_text(),
            "Guest startup or teardown proof is missing")


def exercise_stall(name, scenario, log):
    start = time.monotonic()
    timer = None
    if scenario == "sigterm":
        timer = threading.Timer(2, os.kill, args=(os.getpid(), signal.SIGTERM))
        timer.start()
    try:
        mp("exec", name, "--", "sleep", "60", limit=3 if scenario == "timeout" else 20, log=log)
    except subprocess.TimeoutExpired:
        require(scenario == "timeout", "Expected SIGTERM but reached the guest deadline")
        return {"event": "deadline exceeded", "deadline_seconds": 3, "elapsed_seconds": time.monotonic() - start}
    except Terminated:
        require(scenario == "sigterm", "Unexpected SIGTERM during the timeout test")
        return {"event": "SIGTERM", "elapsed_seconds": time.monotonic() - start}
    finally:
        if timer:
            timer.cancel()
            timer.join()
    raise ValueError("Synthetic guest stall completed without the expected interruption")


def save_bundle(work, destination, report):
    (work / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    files = [path for path in sorted(work.rglob("*")) if path.is_file()]
    (work / "SHA256SUMS").write_text("".join(f"{digest(path)}  {path.relative_to(work)}\n" for path in files))
    with tarfile.open(destination, "x:gz") as package:
        for path in (*files, work / "SHA256SUMS"):
            package.add(path, arcname=str(path.relative_to(work)), recursive=False)
    with tarfile.open(destination, "r:gz") as package:
        for line in (work / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split("  ", 1)
            with package.extractfile(name) as data:
                require(hashlib.file_digest(data, "sha256").hexdigest() == checksum,
                        f"Final bundle verification failed for {name}")


def run(inject=False, scenario=None, destination_dir=None):
    name = f"subnetzero-{secrets.token_hex(6)}"
    destination = (destination_dir or Path.home()) / f"{name}-evidence.tar.gz"
    report = {"vm": name, "image": "24.04", "vm_removed": False, "result": "FAIL",
              "mode": scenario or ("capture-duration-failure" if inject else "normal")}
    errors = []
    # Multipass installed as a snap cannot see the host's private /tmp namespace.
    with tempfile.TemporaryDirectory(prefix="subnetzero-vm-", dir=Path.home()) as temporary:
        root = Path(temporary)
        work = root / "evidence"
        work.mkdir()
        log = work / "host.log"
        log.touch()
        reserved = False
        try:
            require(shutil.which("multipass"), "Multipass is unavailable on this host")
            require(name not in instances(log), "Generated instance name already exists")
            reserved = True
            print(f"Launching disposable Ubuntu VM {name}", flush=True)
            mp("launch", "24.04", "--name", name, "--cpus", "2", "--memory", "2G",
               "--disk", "10G", "--timeout", "600", log=log, limit=660)
            info = mp("info", name, "--format", "json", log=log)
            (work / "vm-info.json").write_text(info)
            kit = root / "guest-kit.tar.gz"
            with tarfile.open(kit, "w:gz") as package:
                package.add(KIT / "lab", arcname="subnetzero-lab")
            mp("transfer", str(kit), f"{name}:subnetzero-kit.tar.gz", log=log)
            print("Running the three-step lifecycle in the VM", flush=True)
            guest_error = None
            guest_script = 'cd "$HOME"; tar -xzf subnetzero-kit.tar.gz; bash subnetzero-lab/guest.sh'
            if inject:
                guest_script += " capture-duration-failure"
            elif scenario:
                guest_script += " checkpoint"
            try:
                mp("exec", name, "--", "bash", "-ec", guest_script, limit=1200, log=log)
            except MultipassError as error:
                guest_error = str(error)
                if not inject:
                    errors.append(guest_error)
            except (ValueError, subprocess.TimeoutExpired) as error:
                errors.append(str(error))
            if scenario and not errors:
                try:
                    report["interruption"] = exercise_stall(name, scenario, log)
                except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                    errors.append(str(error))
                finally:
                    try:
                        mp("exec", name, "--", "bash", "-ec",
                           'cd "$HOME"; bash subnetzero-lab/guest.sh recover', limit=120, log=log)
                    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                        errors.append(f"Guest cleanup: {error}")
            guest = root / "subnetzero-guest-evidence.tar.gz"
            mp("transfer", f"{name}:subnetzero-guest-evidence.tar.gz", str(guest), log=log, limit=90)
            output = verify_guest(guest, work)
            if inject:
                gate_injected_failure(output, guest_error)
                report["expected_guest_failure"] = EXPECTED_ERROR
                report["guest_exit_code"] = 3
            elif scenario:
                gate_interruption(output)
                require("interruption" in report, "The expected interruption was not observed")
                report["guest_cleanup_verified"] = True
            else:
                report["capture_sha256"] = gate_guest(output)
        except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            errors.append(str(error) or "Interrupted")
        finally:
            if reserved:
                try:
                    remove_instance(name, log)
                    report["vm_removed"] = True
                except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                    errors.append(f"VM cleanup: {error}")
            report["errors"] = errors
            proof = "expected_guest_failure" if inject else ("guest_cleanup_verified" if scenario else "capture_sha256")
            report["result"] = "PASS" if not errors and report["vm_removed"] and proof in report else "FAIL"
            success_code = {"timeout": 124, "sigterm": 143}.get(scenario, 3 if inject else 0)
            report["wrapper_exit_code"] = success_code if report["result"] == "PASS" else 1
            save_bundle(work, destination, report)
    print(f"Evidence: {destination}\nSHA-256: {digest(destination)}")
    if report["result"] == "PASS":
        if scenario:
            print(f"VM {scenario.upper()} CLEANUP PASS · wrapper exit {success_code}")
            raise SystemExit(success_code)
        if inject:
            print(f"EXPECTED FAILURE: {EXPECTED_ERROR}")
            print("VM FAILURE CLEANUP SLICE PASS · wrapper exit 3")
            raise SystemExit(3)
        print("DISPOSABLE VM WRAPPER PASS")
    else:
        raise SystemExit(f"FAIL: {errors[0] if errors else 'required evidence or cleanup missing'}")


def interrupted(signum, frame):
    raise Terminated


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inject-capture-duration", action="store_true",
                       help="qualify cleanup after the capture job rejects CAPTURE_DURATION=0")
    modes.add_argument("--test-interruption", choices=("timeout", "sigterm"))
    parser.add_argument("--evidence-directory", type=Path)
    args = parser.parse_args()
    subprocess.run(("sha256sum", "--quiet", "-c", "KIT-SHA256SUMS"), cwd=KIT, check=True)
    run(inject=args.inject_capture_duration, scenario=args.test_interruption, destination_dir=args.evidence_directory)
