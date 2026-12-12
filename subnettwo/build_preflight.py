"""Build the paired preflight operator ZIP from the current Git commit."""
import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(("git", "-C", str(ROOT), *args))


def zip_bytes(files):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, data in sorted(files.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return buffer.getvalue()


def build():
    commit = git("rev-parse", "HEAD").decode().strip()
    runtime = {
        name: git("show", f"{commit}:subnetone/{name}")
        for name in ("preflight.py", "inventory_access.py", "docker_snapshot.py")
    }
    runtime["__main__.py"] = git("show", f"{commit}:subnettwo/paired_preflight.py")
    runtime["build_info.py"] = f"SOURCE_COMMIT = {commit!r}\n".encode()
    files = {name: git("show", f"{commit}:subnettwo/{name}")
             for name in ("README.md", "instance-a.json", "instance-b.json")}
    files["subnettwo-preflight.pyz"] = zip_bytes(runtime)
    files["SHA256SUMS"] = "".join(f"{sha256(data).hexdigest()}  {name}\n"
                                for name, data in sorted(files.items())).encode()
    return zip_bytes(files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = build()
    with args.output.open("xb") as stream:
        stream.write(data)
    print(f"{sha256(data).hexdigest()}  {args.output}")
