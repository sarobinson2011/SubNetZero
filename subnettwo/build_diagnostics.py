"""Build the private SubNetTwo paired diagnostic executable."""
import argparse
from hashlib import sha256
from pathlib import Path
from build_preflight import git, zip_bytes

def build():
    commit = git("rev-parse", "HEAD").decode().strip()
    def read(path):
        return git("show", f"{commit}:{path}")
    files = {name: read("subnetone/"+name) for name in
             ("preflight.py", "inventory_access.py", "docker_snapshot.py")}
    for name in ("live_overlap.py", "paired_preflight.py", "diag_guest.py", "diag_review.py"):
        files[name] = read("subnettwo/"+name)
    files["vm.py"] = read("source/appliance/vm.py")
    files["baseline_review.py"] = read("source/handoff/review.py")
    files["__main__.py"] = read("subnettwo/diagnostics.py")
    files["build_info.py"] = f"SOURCE_COMMIT = {commit!r}\n".encode()
    for path in git("ls-tree","-r","--name-only",commit,"source/appliance/lab").decode().splitlines():
        files[path.removeprefix("source/appliance/")] = read(path)
    return zip_bytes(files)

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    output=parser.parse_args().output
    data=build()
    with output.open("xb") as stream:
        stream.write(data)
    print(sha256(data).hexdigest(),output)
