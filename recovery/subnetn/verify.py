"""Offline verification of the private SubNetN mirror."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

here = Path(__file__).resolve().parent
pins = json.loads((here / "pins.json").read_text())
bundle = here / "SubNetN-source.bundle"

def check(label, value):
    if pins[label] != value:
        raise SystemExit("Mismatch " + label)
    print(label, value, flush=True)

def digest(data):
    return hashlib.sha256(data).hexdigest()

check("bundle", digest(bundle.read_bytes()))
with tempfile.TemporaryDirectory() as work:
    repo = Path(work) / "src"
    subprocess.run(["git", "clone", "-q", "-b", "subnetn/v0.1.0", bundle, repo], check=True)
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo).decode().strip()
    git("fsck", "--full", "--strict")
    check("commit", git("rev-parse", "HEAD"))
    check("tree", git("rev-parse", "HEAD^{tree}"))
    for name in git("ls-files").splitlines():
        mirror = here.parents[1] / name
        if mirror.is_symlink() or mirror.read_bytes() != (repo / name).read_bytes():
            raise SystemExit("Source differs " + name)
    target = Path(work) / "SubNetN-0.1.0-rc2.zip"
    subprocess.run([sys.executable, "-IB", "subnetn/build.py", target], cwd=repo, check=True)
    check("zip", digest(target.read_bytes()))
    with zipfile.ZipFile(target) as z:
        check("pyz", digest(z.read("SubNetN.pyz")))
