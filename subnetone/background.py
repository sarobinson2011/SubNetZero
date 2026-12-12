"""Start the ordinary-user pair and seal a single return, including an early stop."""
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

import inventory_access

RETURN = "SubNetOne-rc3-return.tar.gz"


def paths(dest):
    return dest.with_name(dest.name + ".log"), dest.with_name(dest.name + ".status.json"), dest.parent / RETURN


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def seal(dest, result):
    log, status, archive = paths(dest)
    result["state"] = "FINISHED"
    result["finished_utc"] = timestamp()
    status_bytes = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    with tempfile.NamedTemporaryFile(dir=dest.parent) as temp:
        with tarfile.open(fileobj=temp, mode="w:gz") as bundle:
            entry = tarfile.TarInfo(status.name)
            entry.size = len(status_bytes)
            entry.mode = 0o600
            bundle.addfile(entry, io.BytesIO(status_bytes))
            bundle.add(log, arcname=log.name, recursive=False)
            if dest.is_dir():
                files = []
                if (dest / "SHA256SUMS").is_file():
                    files.append(dest / "SHA256SUMS")
                for run in sorted(dest.iterdir()):
                    if not run.is_dir() or run.is_symlink():
                        continue
                    archives = list(run.glob("*-evidence.tar.gz"))
                    files.extend(archives)
                    if (run / "SHA256SUMS").is_file():
                        files.append(run / "SHA256SUMS")
                    if not archives:
                        files += [p for p in (run / "observations").rglob("*") if p.is_file()]
                for path in files:
                    if path.is_symlink():
                        raise ValueError(f"Unexpected symbolic link in return: {path.name}")
                    bundle.add(path, arcname=str(path.relative_to(dest.parent)), recursive=False)
        temp.flush()
        temp.seek(0)
        checksum = hashlib.file_digest(temp, "sha256").hexdigest()
        os.link(temp.name, archive)
    with archive.with_suffix(archive.suffix + ".sha256").open("x") as sidecar:
        sidecar.write(f"{checksum}  {archive.name}\n")
    with tempfile.NamedTemporaryFile(dir=status.parent, delete=False) as temp:
        temp.write(status_bytes)
    os.replace(temp.name, status)


def stop(dest, metadata, detail, code=1):
    log, _, _ = paths(dest)
    with log.open("a") as stream:
        print(detail, file=stream)
    seal(dest, {**metadata, "result": "STOPPED", "exit_code": code, "detail": detail})


def provenance(sha, lab, run_id, package):
    return {"package_sha256": sha, "lab": lab, "run_id": run_id, "package": package.name}


def worker(package, sha, lab, run_id, dest):
    info = provenance(sha, lab, run_id, package)
    try:
        args = [sys.executable, "-IB", str(package), "--sha256", sha, "pair",
                "--lab", lab, "--run-id", run_id, "--output", str(dest)]
        rc = subprocess.run(args, stdin=subprocess.DEVNULL, pass_fds=inventory_access.channel_fds()).returncode
    except (Exception, KeyboardInterrupt) as exc:
        stop(dest, info, f"Unattended pair stopped: {exc}")
        return 1
    finally:
        for fd in inventory_access.channel_fds():
            os.close(fd)
    seal(dest, {**info, "result": "COMPLETED" if rc == 0 else "STOPPED", "exit_code": rc,
                "detail": "Pair completed" if rc == 0 else "Pair stopped; inspect the log and observations"})
    return rc


def start(package, sha, lab, run_id, dest):
    if os.geteuid() == 0:
        raise ValueError("Run as the ordinary Ubuntu operator from a terminal")
    log, status, archive = paths(dest)
    if dest.exists() or archive.exists() or archive.with_suffix(archive.suffix + ".sha256").exists():
        raise FileExistsError("Use a fresh job directory containing no previous pair or return")
    info = provenance(sha, lab, run_id, package)
    channel = None
    with status.open("x") as initial:
        initial.write(json.dumps({**info, "state": "RUNNING", "started_utc": timestamp()}) + "\n")
    with log.open("x") as output:
        try:
            channel = inventory_access.start_channel(output)
            env = os.environ.copy()
            env.pop(inventory_access.READ, None)
            env.pop(inventory_access.WRITE, None)
            fds = ()
            if channel is not None:
                fds = (channel.stdout.fileno(), channel.stdin.fileno())
                env.update({inventory_access.READ: str(fds[0]), inventory_access.WRITE: str(fds[1])})
            args = [sys.executable, "-IB", str(package), "--sha256", sha, "_worker",
                    "--lab", lab, "--run-id", run_id, "--output", str(dest)]
            proc = subprocess.Popen(args, env=env, start_new_session=True, pass_fds=fds,
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        except (Exception, KeyboardInterrupt) as exc:
            output.flush()
            stop(dest, info, f"Startup stopped before provisioning: {exc}")
            raise
        finally:
            if channel is not None:
                channel.stdin.close()
                channel.stdout.close()
    print(f"Background PID {proc.pid}\nLog: {log}\nStatus: {status}\nReturn: {archive}", flush=True)
