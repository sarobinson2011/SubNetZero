"""Build the SubNetTwo live-overlap kit from committed source."""
import argparse
from hashlib import sha256
from pathlib import Path

from build_preflight import git, zip_bytes

LAB_FILES = (
    ".env.example", "db/pg_hba.conf", "db/seed.sql", "docker-compose.yml", "down.sh",
    "guest.sh", "isolation.py", "src/Dockerfile", "src/app.py", "test.sh", "up.sh", "vn.sh",
)


def build():
    commit = git("rev-parse", "HEAD").decode().strip()
    files = {name: git("show", f"{commit}:subnetone/{name}")
             for name in ("preflight.py", "inventory_access.py", "docker_snapshot.py")}
    files["vm.py"] = git("show", f"{commit}:source/appliance/vm.py")
    files["paired_preflight.py"] = git("show", f"{commit}:subnettwo/paired_preflight.py")
    files["__main__.py"] = git("show", f"{commit}:subnettwo/live_overlap.py")
    files["build_info.py"] = f"SOURCE_COMMIT = {commit!r}\n".encode()
    files.update({f"lab/{name}": git("show", f"{commit}:source/appliance/lab/{name}") for name in LAB_FILES})
    # Add a failure-only observation to this package, leaving the frozen appliance intact.
    files["lab/startup_evidence.py"] = git("show", f"{commit}:subnettwo/startup_evidence.py")
    anchor = b"startup_status=$status\n"
    hook = b"""if [[ $mode == checkpoint && $startup_status != 0 ]]; then
    timeout -k 2 50 python3 -IB ./startup_evidence.py >/dev/null 2>&1 ||
        printf '%s\\n' 'Startup diagnostics incomplete' >output/diagnostics-error.txt
fi
"""
    guest = files["lab/guest.sh"]
    if guest.count(anchor) != 1:
        raise ValueError("Unable to locate guest startup result")
    files["lab/guest.sh"] = guest.replace(anchor, anchor + hook)
    return zip_bytes(files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = build()
    with args.output.open("xb") as stream:
        stream.write(data)
    print(f"{sha256(data).hexdigest()}  {args.output}")
