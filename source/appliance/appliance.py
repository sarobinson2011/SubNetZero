"""Qualify a disposable Ubuntu VM as a portable diagnostic appliance."""
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile

import verify
from vm import KIT, MultipassError, digest, instances, mp, remove_instance, require, save_bundle, verify_guest


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def guest_case(case, kit, mode):
    case.mkdir(parents=True)
    name = f"subnetzero-{secrets.token_hex(6)}"
    log = case / "host.log"
    require(name not in instances(log), "Disposable VM name already exists")
    result = {"vm": name, "vm_removed": False, "mode": mode}
    try:
        mp("launch", "24.04", "--name", name, "--cpus", "2", "--memory", "2G", "--disk", "10G",
           "--timeout", "600", log=log, limit=660)
        (case / "vm-info.json").write_text(mp("info", name, "--format", "json", log=log))
        mp("transfer", str(kit), f"{name}:subnetzero-kit.tar.gz", log=log)
        command = 'cd "$HOME"; tar -xzf subnetzero-kit.tar.gz; bash subnetzero-lab/guest.sh ' + mode
        failure = None
        try:
            mp("exec", name, "--", "bash", "-ec", command, limit=2400, log=log)
        except (MultipassError, subprocess.TimeoutExpired) as error:
            failure = error
        with tempfile.TemporaryDirectory(prefix="subnetzero-appliance-transfer-", dir=Path.home()) as directory:
            archive = Path(directory) / "guest-evidence.tar.gz"
            mp("transfer", f"{name}:subnetzero-guest-evidence.tar.gz", str(archive), log=log, limit=120)
            verify_guest(archive, case)
        require((isinstance(failure, MultipassError) if mode == "diagnostic-reject" else failure is None),
                f"Guest exit differed from expected {mode}: {failure}")
        result["proof_sha256"] = verify.verify_case(case, mode)
    finally:
        try:
            remove_instance(name, log)
            result["vm_removed"] = True
        finally:
            dump(case / "host-receipt.json", result)
    return result


def seal_guest(case):
    root = case / "output"
    manifest = root / "SHA256SUMS"
    paths = sorted(path for path in root.rglob("*") if path.is_file() and path != manifest)
    manifest.write_text("".join(f"{digest(path)}  {path.relative_to(case)}\n" for path in paths))


def controls(source, work):
    outcomes = {}
    with tempfile.TemporaryDirectory(prefix="appliance-controls-", dir=work) as directory:
        copy = Path(directory) / "case"
        for kind, message in (("changed_capture", "Evidence checksum failed"),
                              ("neighbour_citation", "Neighbour citation"),
                              ("missing_teardown", "Guest teardown receipt missing")):
            shutil.copytree(source, copy)
            baseline = copy / "output/diagnostic"
            if kind == "changed_capture":
                with (baseline / "shared-cases/case-01/shared.pcap").open("ab") as stream:
                    stream.write(b"changed capture")
            elif kind == "missing_teardown":
                (copy / "output/teardown.log").unlink()
                seal_guest(copy)
            else:
                # Select the same address-distinct neighbour on the derived trace as the negative VM case.
                sys_path = KIT / "lab/diagnostic-kit/tools"
                sys.path.insert(0, str(sys_path))
                try:
                    from verify_dns import decode_pcap
                    neighbour = next(packet.number for packet in decode_pcap(baseline / "shared-cases/case-01/shared.pcap")
                                     if packet.source[0].startswith("172.29.") or packet.source[0] == "127.0.0.2")
                finally:
                    sys.path.remove(str(sys_path))
                verdicts = verify.read(baseline / "verdicts.json")
                verdicts["case-01"]["references"].append(f"packet:{neighbour}")
                dump(baseline / "verdicts.json", verdicts)
                scored = verify.read(baseline / "result.json")
                scored["decisions"]["case-01"]["references"] = verdicts["case-01"]["references"]
                dump(baseline / "result.json", scored)
                binding = verify.read(baseline / "verdict-binding.json")
                binding["verdicts_sha256"] = digest(baseline / "verdicts.json")
                dump(baseline / "verdict-binding.json", binding)
                seal_guest(copy)
            try:
                verify.verify_case(copy, "diagnostic")
            except ValueError as error:
                require(message in str(error), f"Wrong rejection for {kind}: {error}")
                outcomes[kind] = str(error)
            else:
                raise ValueError(f"Evidence control unexpectedly verified: {kind}")
            shutil.rmtree(copy)
    dump(work / "negative-controls.json", outcomes)


def main():
    subprocess.run(("sha256sum", "--quiet", "-c", "KIT-SHA256SUMS"), cwd=KIT, check=True)
    destination = Path.home() / f"subnetzero-appliance-{secrets.token_hex(6)}-evidence.tar.gz"
    result = {"result": "FAIL", "cases": {}}
    problem = None
    with tempfile.TemporaryDirectory(prefix="subnetzero-appliance-", dir=Path.home()) as directory:
        root = Path(directory)
        work = root / "evidence"
        work.mkdir()
        try:
            require(shutil.which("multipass"), "Multipass is unavailable on this host")
            kit = root / "guest-kit.tar.gz"
            with tarfile.open(kit, "w:gz") as target:
                target.add(KIT / "lab", arcname="subnetzero-lab")
            for mode in verify.MODES:
                print(f"Running disposable VM: {mode}", flush=True)
                result["cases"][mode] = guest_case(work / "cases" / mode, kit, mode)
                print(f"PASS {mode} evidence and VM teardown", flush=True)
            controls(work / "cases/diagnostic", work)
            result["result"] = "PASS"
        except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            problem = str(error) or "Interrupted"
            result["error"] = problem
        save_bundle(work, destination, result)
    print(f"Evidence: {destination}\nSHA-256: {digest(destination)}", flush=True)
    if problem:
        raise SystemExit(f"FAIL: {problem}")
    try:
        verify.verify(destination)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError) as error:
        raise SystemExit(f"FAIL: {error}") from None
    print("PORTABLE DIAGNOSTIC APPLIANCE PASS · 12/12", flush=True)


if __name__ == "__main__":
    main()
