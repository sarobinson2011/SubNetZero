"""Run the fresh-only diagnostic workload inside the provisioned guest."""
import argparse
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import run

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--reject-neighbour-citation", action="store_true")
args = parser.parse_args()
try:
    subprocess.run(("sha256sum", "--quiet", "-c", "KIT-SHA256SUMS"), cwd=run.KIT, check=True)
    run.live(args.output.resolve(), True, run.digest(run.KIT / "KIT-SHA256SUMS"),
             args.reject_neighbour_citation)
except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
    raise SystemExit(f"FAIL: {error}") from None
