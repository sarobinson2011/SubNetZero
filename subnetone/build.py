"""Reproduce the private SubNetOne package from a Git commit and its accepted baseline ZIP."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
BASE = "SubNetZero-v0.0.0.zip"
SHA = "301dae012c3c6df253473397d8f61fa0963ebf4c63aac1e9b5a6e35f03e55d8a"


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def build(base, output):
    data = base.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("Baseline digest mismatch")
    commit = git("rev-parse", "HEAD").decode().strip()
    files = {BASE: data}
    for name in ("__main__.py", "runner.py", "preflight.py", "background.py", "inventory_access.py", "docker_snapshot.py", "README.md"):
        files[name] = git("show", commit + ":subnetone/" + name)
    provenance = {"commit": commit, "baseline_commit": "ed3fa8cde6f1e54a7b302d79457d428e20157467",
                  "baseline_sha256": SHA}
    files["SOURCE.json"] = (json.dumps(provenance, sort_keys=True, indent=2) + "\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as packet:
        for name, value in sorted(files.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            packet.writestr(entry, value)
    data = buf.getvalue()
    with tempfile.NamedTemporaryFile(dir=output.parent) as spool:
        spool.write(data)
        spool.flush()
        try:
            os.link(spool.name, output)
        except FileExistsError:
            if output.read_bytes() != data:
                raise ValueError("Destination already holds a different build")
    print(f"{hashlib.sha256(data).hexdigest()}  {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.baseline, args.output)
