"""Check two proposed local lab instances without provisioning anything."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import http.client
from ipaddress import IPv4Network, ip_network
from itertools import combinations
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import inventory_access
import preflight
from build_info import SOURCE_COMMIT

FIELDS = {"lab_id", "run_id", "dmz_cidr", "backend_cidr", "evidence_path"}
PRIVATE_RANGES = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
RESOURCES = {"cpu": 2, "memory_bytes": 4 * preflight.GIB, "disk_bytes": 24 * preflight.GIB}


def pairs_to_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"duplicate field {key!r}")
        data[key] = value
    return data


def digest(data):
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(canonical).hexdigest()


def read_config(path, root):
    data = json.loads(path.read_bytes(), object_pairs_hook=pairs_to_object)
    if not isinstance(data, dict) or data.keys() != FIELDS:
        raise ValueError("expected exactly these fields: " + ", ".join(sorted(FIELDS)))
    if any(not isinstance(value, str) or not value.strip() for value in data.values()):
        raise ValueError("all fields must be non-empty strings")
    lab, run = data["lab_id"], data["run_id"]
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,23}", lab):
        raise ValueError("lab_id must start with a lowercase letter and use 1–24 lowercase letters, digits or hyphens")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", run):
        raise ValueError("run_id must use 1–40 lowercase letters, digits or hyphens and start with a letter or digit")
    target = (root / data["evidence_path"]).resolve()
    if target == root or not target.is_relative_to(root):
        raise ValueError(f"evidence_path must resolve strictly under {root}")
    for key in ("dmz_cidr", "backend_cidr"):
        network = ip_network(data[key], strict=True)
        if not isinstance(network, IPv4Network) or network.num_addresses < 8 or not any(
                network.subnet_of(block) for block in PRIVATE_RANGES):
            raise ValueError(f"{key} must be a private IPv4 network with at least eight addresses")
        data[key] = str(network)
    effective = {**data, "evidence_path": str(target), "vm_name": f"snt-{lab}",
                 "network_names": {"dmz": f"snt-{lab}-dmz", "backend": f"snt-{lab}-backend"},
                 "resources": RESOURCES}
    return {"effective": effective, "configuration_sha256": digest(effective)}


def ranges(configs):
    return [(f"{chr(65 + index)}.{field}", IPv4Network(config[field]))
            for index, config in enumerate(configs) for field in ("dmz_cidr", "backend_cidr")]


def pair_errors(configs, receipt):
    first, second = configs
    errors = []
    for field in ("lab_id", "run_id", "vm_name"):
        if first[field] == second[field]:
            errors.append(f"Both instances use {field}={first[field]!r}.")
    paths = [Path(config["evidence_path"]) for config in configs]
    if paths[0].is_relative_to(paths[1]) or paths[1].is_relative_to(paths[0]):
        errors.append(f"Evidence paths overlap: {paths[0]} and {paths[1]}.")
    for target in paths:
        if target.exists() or any(parent.exists() and not parent.is_dir() for parent in target.parents):
            errors.append(f"Evidence path is occupied or blocked by an existing file: {target}.")
        if receipt.is_relative_to(target):
            errors.append(f"The preflight receipt path is inside the proposed evidence path {target}.")
    for (a, left), (b, right) in combinations(ranges(configs), 2):
        if left.overlaps(right):
            errors.append(f"{a} {left} overlaps {b} {right}.")
    return errors


def host_errors(configs, host, required):
    errors = list(host["errors"])
    existing_networks = set(host["networks"])
    for key, record in host["raw"].items():
        if key.endswith("/docker.sock"):
            existing_networks.update(row["name"] for row in record["networks"])
    for config in configs:
        if config["vm_name"] in host["instances"]:
            errors.append(f"VM name already exists: {config['vm_name']}.")
        for name in config["network_names"].values():
            if name in existing_networks:
                errors.append(f"Network name already exists: {name}.")
    installed_ranges = [ip_network(net) for net in host["ranges"]]
    for label, proposed in ranges(configs):
        for occupied in installed_ranges:
            if occupied.version == 4 and proposed.overlaps(occupied):
                errors.append(f"{label} {proposed} overlaps host range {occupied}.")
    for key, minimum in required.items():
        available = host.get("resources", {}).get("available_" + key)
        if available is None:
            errors.append(f"Combined {key} capacity unavailable; the pair requires {minimum}.")
        elif available < minimum:
            errors.append(f"Insufficient {key}: pair requires {minimum}, host has {available}.")
    return errors


def live_inventory(output_dir):
    os.environ.pop(inventory_access.READ, None)
    os.environ.pop(inventory_access.WRITE, None)
    channel = None
    try:
        channel = inventory_access.start_channel(sys.stderr)
        if channel is not None:
            os.environ[inventory_access.READ] = str(channel.stdout.fileno())
            os.environ[inventory_access.WRITE] = str(channel.stdin.fileno())
        return preflight.collect(None, output_dir, ranges=(), check_resources=False)
    finally:
        os.environ.pop(inventory_access.READ, None)
        os.environ.pop(inventory_access.WRITE, None)
        if channel is not None:
            channel.stdin.close()
            channel.stdout.close()


def evaluate(config_files, root, receipt, collect=live_inventory):
    report = {"schema": "subnettwo.paired-preflight.v1", "source_commit": SOURCE_COMMIT,
              "checked_utc": datetime.now(timezone.utc).isoformat(),
              "scope": "read-only same-host preflight", "result": "BLOCKED",
              "configs": [], "errors": [], "host": None,
              "combined_required": {key: 2 * value for key, value in RESOURCES.items()}}
    for path in config_files:
        try:
            report["configs"].append(read_config(path, root))
        except (OSError, ValueError, RuntimeError) as error:
            report["errors"].append(f"{path}: {error}")
    if report["errors"]:
        return report
    configs = [row["effective"] for row in report["configs"]]
    report["errors"] = pair_errors(configs, receipt)
    if report["errors"]:
        return report
    try:
        report["host"] = collect(receipt.parent)
        report["errors"] = host_errors(configs, report["host"], report["combined_required"])
    except (OSError, ValueError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
        report["errors"].append(f"Host inventory unavailable: {error}")
    if not report["errors"]:
        report["result"] = "PASS"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instance_a", type=Path)
    parser.add_argument("instance_b", type=Path)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    root, receipt = args.evidence_root.resolve(), args.receipt.resolve()
    if receipt.exists() or not receipt.parent.is_dir():
        parser.error("use an unused receipt path under an existing directory")
    if os.geteuid() == 0:
        parser.error("run as the ordinary operator; the Docker inventory helper may prompt separately")
    try:
        report = evaluate((args.instance_a, args.instance_b), root, receipt)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=receipt.parent) as pending:
            json.dump(report, pending, indent=2, sort_keys=True)
            pending.write("\n")
            pending.flush()
            os.link(pending.name, receipt)
    except OSError as error:
        parser.exit(2, f"Could not write receipt: {error}\n")
    print(f"{report['result']} · {receipt}")
    for error in report["errors"]:
        print(error)
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
