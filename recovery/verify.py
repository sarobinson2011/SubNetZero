"""Restore and rebuild the accepted SubNetTwo executable offline."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BUNDLE = HERE / "SubNetTwo-Diagnostics-source.bundle"
PINS = HERE / "pins.json"
PINS_SHA256 = "95bec61a0cc09d630e991dc824525288551c8f6df3c01f0794950618a27c75d9"
EXTRAS = {".gitignore", "FAMILY.md", "recovery/pins.json", "recovery/verify.py",
          "recovery/" + BUNDLE.name}


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL  " + message)


def checked(path, expected):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == expected, "SHA-256 mismatch for " + path.name)
    return data


def verify(work, archives):
    pins = json.loads(checked(PINS, PINS_SHA256))
    hashes = pins["sha256"]
    bundle = work / BUNDLE.name
    bundle.write_bytes(checked(BUNDLE, hashes[BUNDLE.name]))
    for archive in archives:
        require(archive.name in pins["zip_sha256"], "unrecognized archive " + archive.name)
        checked(archive, pins["zip_sha256"][archive.name])
        print("Matched", archive.name)

    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PYTHON"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ALLOW_PROTOCOL="file", GIT_NO_REPLACE_OBJECTS="1", PYTHONNOUSERSITE="1")

    def git(repo, *args):
        return subprocess.check_output(["git", *args], cwd=repo, env=env).decode().strip()

    # An empty repository cannot supply a missing prerequisite to the bundle.
    git(work, "init", "-q", "--bare", "empty.git")
    git(work / "empty.git", "bundle", "verify", str(bundle))
    src = work / "src"
    git(work, "clone", "-q", "-b", "subnettwo/diagnostics", str(bundle), str(src))
    source = pins["source"]
    commit = git(src, "rev-parse", "HEAD")
    require(commit == source["diagnostics"], "wrong source commit")
    require(git(src, "rev-parse", "HEAD^{tree}") == pins["diagnostics_tree"], "wrong tree")
    for older, newer in zip(("v0.0.0", "rc3", "preflight", "overlap"),
                            ("rc3", "preflight", "overlap", "diagnostics")):
        git(src, "merge-base", "--is-ancestor", source[older], source[newer])
    print("Restored", commit)

    for name in ("subnettwo/instance-a.json", "subnettwo/instance-b.json"):
        checked(ROOT / name, hashes[name])
        git(src, "diff", "--exit-code", source["preflight"], "HEAD", "--", name)
    files = set(git(src, "ls-files", "-z").rstrip("\0").split("\0"))
    for name in sorted(files):
        path = ROOT / name
        require(not path.is_symlink() and path.read_bytes() == (src / name).read_bytes(),
                "source mismatch for " + name)
    if (ROOT / ".git").exists():
        tracked = set(git(ROOT, "ls-files", "-z").rstrip("\0").split("\0"))
        require(tracked == files | EXTRAS, "unexpected tracked file set on family branch")
    print("Matched both configurations and", len(files), "original files")

    output = work / "SubNetTwo-Diagnostics.pyz"
    subprocess.run([sys.executable, "-B", "subnettwo/build_diagnostics.py", str(output)],
                   cwd=src, env=env, stdout=subprocess.PIPE, check=True)
    checked(output, hashes[output.name])
    print("PASS ", hashes[output.name], output.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="*", type=Path, help="optional original ZIPs by filename")
    try:
        with TemporaryDirectory() as temp:
            verify(Path(temp), parser.parse_args().archives)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise SystemExit(f"FAIL  {exc}") from exc
