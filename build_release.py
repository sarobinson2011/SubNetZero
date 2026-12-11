"""Build the private distribution from the annotated SubNetZero v0 tag."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
TAG = "v0.0.0"


def git(*args, repo=ROOT):
    return subprocess.check_output(("git", "-C", str(repo), *args))


def build(destination):
    ref = f"refs/tags/{TAG}"
    provenance = {"tag": TAG, "tag_object": git("rev-parse", ref + "^{tag}").decode().strip(),
                  "commit": git("rev-parse", ref + "^{commit}").decode().strip(),
                  "git_bundle": "source.bundle"}
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", ref))) as snapshot:
        files = {item.name: snapshot.extractfile(item).read() for item in snapshot if item.isfile()}
    with tempfile.TemporaryDirectory() as temporary:
        # Give a clone a branch at the release commit. Export only that branch and the release tag.
        repo = Path(temporary) / "release.git"
        git("init", "--quiet", "--bare", "--initial-branch=main", str(repo))
        git("fetch", "--quiet", "--no-tags", str(ROOT), f"{ref}:{ref}", repo=repo)
        git("update-ref", "refs/heads/main", provenance["commit"], repo=repo)
        history = Path(temporary) / "source.bundle"
        git("-c", "pack.threads=1", "-c", "pack.window=0", "-c", "pack.compression=6",
            "bundle", "create", "--version=2", str(history), "HEAD", "refs/heads/main", ref, repo=repo)
        files["source.bundle"] = history.read_bytes()
    files["SOURCE.json"] = (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode()
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n"
                                for name in sorted(files)).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as package:
        for name in sorted(files):
            entry = zipfile.ZipInfo(name)  # canonical ZIP epoch and stored bytes
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            package.writestr(entry, files[name])
    payload = buffer.getvalue()
    with tempfile.NamedTemporaryFile(dir=destination.parent) as staged:
        staged.write(payload)
        staged.flush()
        try:
            os.link(staged.name, destination)
        except FileExistsError:
            if destination.read_bytes() != payload:
                raise SystemExit(f"FAIL: a different file already exists at {destination}")
    print(f"{hashlib.sha256(payload).hexdigest()}  {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?", default=Path(f"SubNetZero-{TAG}.zip"))
    build(parser.parse_args().output)
