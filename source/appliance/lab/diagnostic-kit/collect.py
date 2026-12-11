#!/usr/bin/env python3
"""Collect six or more fresh isolated lab histories and rebuild their raw summaries."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import collect_db
import collect_dns
from tools import legacy_reconstruct

KIT = Path(__file__).resolve().parent
DNS = "name-resolution failure"


def collect(root, plan_file):
    plan = json.loads(plan_file.read_text())
    private = root / "private"
    private.mkdir()
    (root / "public").mkdir()
    reviewed = root / "reviewer-summaries"
    reviewed.mkdir()
    completed = []
    teardown = "incomplete"
    try:
        for name, spec in plan.items():
            fixture = spec["fixture"]
            print(f"Collecting {name}", flush=True)
            if fixture == DNS:
                (private / name).mkdir()
                collect_dns.run_lab(private / name, prepare=False)
                raw = (sys.executable, "-B", str(KIT / "tools" / "dns_case.py"), str(private / name))
                card = json.loads(subprocess.run(raw, check=True, capture_output=True, text=True).stdout)
            else:
                public = root / "public" / name
                collect_db.run_case(private / name, public, fixture, fixture)
                card = legacy_reconstruct.reconstruct_case(root, name)
                old = json.loads((public / "public.json").read_text())
                if old["http"] != card["http"] or old["database"] != card["database"]:
                    raise ValueError(f"{name}: collector and independent capture facts disagree")
            target = reviewed / name
            target.mkdir()
            (target / "public.json").write_text(json.dumps(card, indent=2, sort_keys=True) + "\n")
            completed.append(name)
        collect_db.labtools.confirm_down()
        teardown = "verified"
    finally:
        (root / "collection-receipt.json").write_text(json.dumps({
            "completed_cases": completed, "finished_at": datetime.now(timezone.utc).isoformat(),
            "teardown": teardown,
        }, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("plan", type=Path)
    args = parser.parse_args()
    try:
        collect(args.raw.resolve(), args.plan.resolve())
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"FAIL: {error}") from None


if __name__ == "__main__":
    main()
