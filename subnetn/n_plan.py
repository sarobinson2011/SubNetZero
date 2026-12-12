"""SubNetN v1. Pure plan/replay core followed by a read-only Ubuntu adapter."""

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_network
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from uuid import UUID, uuid4

from build_info import SOURCE_COMMIT
from paired_preflight import PRIVATE_RANGES, RESOURCES, digest, pairs_to_object
import preflight

GIB = 2 ** 30
POLICY = {"version": 1, "per_guest": RESOURCES, "evidence_bytes": GIB,
          "lan_prefix": 24, "offline_only": "198.18.0.0/15",
          "max_slots": 8, "graduation_peak": 2}


class Blocked(ValueError):
    """A refused plan still provides a machine-readable dry-run decision."""

    def __init__(self, receipt):
        self.receipt = receipt
        super().__init__(" | ".join(receipt["reasons"]))


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _keys(value, keys, where):
    _check(type(value) is dict and value.keys() == set(keys.split()),
           f"Expected exactly {keys} in {where}")


def _text(value, where):
    _check(type(value) is str and value.strip() and not re.search(r"[\x00-\x1f\x7f]", value),
           f"Invalid {where}")
    return value


def _count(n, where):
    _check(type(n) is int and n >= 0, f"Expected a nonnegative integer in {where}")
    return n


def _path(value):
    _text(value, "absolute path")
    path = Path(value)
    _check(path.is_absolute() and len(path.parts) >= 2 and not value.startswith("//")
           and ".." not in path.parts and "\\" not in value and str(path) == value,
           "Expected a canonical absolute path without traversal")
    return path


def parse_request(data):
    _check(type(data) is dict, "Expected a request object")
    req = {"mode": "simultaneous", **data}
    _keys(req, "schema_version mode n cohort pool job_root", "request")
    _check(_count(req["schema_version"], "schema_version") == 1, "Expected schema_version 1")
    _check(2 <= _count(req["n"], "n") <= POLICY["max_slots"], "n must be 2 through 8")
    _check(req["mode"] == "simultaneous" or (req["mode"] == "graduation" and req["n"] == 3),
           "Use simultaneous, or graduation with n=3")
    _check(re.fullmatch(r"[a-z][a-z0-9]{0,11}", _text(req["cohort"], "cohort")), "Invalid cohort")
    pool = IPv4Network(_text(req["pool"], "pool"))
    _check(str(pool) == req["pool"] and 16 <= pool.prefixlen <= 24 and
           any(pool.subnet_of(block) for block in PRIVATE_RANGES),
           "Expected a canonical RFC1918 IPv4 /16 through /24 pool")
    _path(req["job_root"])
    return req


def _unique(values, label):
    _check(type(values) is list, f"Missing {label} list")
    for value in values:
        _text(value, label)
    _check(len(set(values)) == len(values), f"Duplicate {label}")
    return sorted(values)


def _rows(inv, group, fields):
    rows = inv[group]
    _check(type(rows) is list, f"Missing {group} inventory")
    for row in rows:
        _keys(row, fields, group)
    if "name" in fields.split():
        _unique([row["name"] for row in rows], f"{group} name")
        rows.sort(key=lambda row: row["name"])
    return rows


def normalize(inventory):
    """Reject incomplete inventory. Keep static observations separate from headroom."""
    inv = deepcopy(inventory)
    _keys(inv, "schema_version host instances networks routes interfaces docker resources", "inventory")
    _check(_count(inv["schema_version"], "inventory version") == 1, "Unknown inventory version")
    host = inv["host"]
    _keys(host, "name boot_id os release architecture kernel driver python multipass storage_path "
          "storage_device storage_mount evidence_device", "host")
    for key, value in host.items():
        _text(value, key)
    _check(host["os"] == "ubuntu" and host["release"] == "24.04" and host["driver"] == "qemu"
           and re.fullmatch(r"3\.12\.\d+", host["python"]), "Require Ubuntu 24.04, Python 3.12 and QEMU")
    _check(str(UUID(host["boot_id"])) == host["boot_id"], "Invalid host boot ID")
    _check(_path(host["storage_path"]).is_relative_to(Path(host["storage_mount"]))
           and Path(host["storage_mount"]).is_absolute(), "Unrelated storage mount")
    for key in ("storage_device", "evidence_device"):
        _check(re.fullmatch(r"\d+:\d+", host[key]), "Invalid backing device")
    resources = inv["resources"]
    _keys(resources, "eligible_cpu available_memory_bytes storage_free_bytes evidence_free_bytes", "resources")
    for key, value in resources.items():
        _count(value, key)

    for vm in _rows(inv, "instances", "name state ipv4 cpu"):
        _check(vm["state"] in ("Running", "Stopped", "Suspended", "Deleted"),
               f"Unstable or unknown Multipass state for {vm['name']}")
        running = vm["state"] == "Running"
        _check((_count(vm["cpu"], "committed CPUs") > 0) == running, "Incomplete CPU commitments")
        vm["ipv4"] = _unique(vm["ipv4"], "guest address")
        _check(not running or vm["ipv4"], "Missing running guest addresses")
        for addr in vm["ipv4"]:
            IPv4Address(addr)
    for row in _rows(inv, "networks", "name type"):
        _text(row["type"], "Multipass network type")
    for row in _rows(inv, "interfaces", "name addresses"):
        row["addresses"] = _unique(row["addresses"], "interface address")
        for addr in row["addresses"]:
            interface = IPv4Interface(addr)
            _check(str(interface) == addr and interface.network.prefixlen, "Invalid interface prefix")
    for row in _rows(inv, "routes", "dst dev gateway table type"):
        for key in ("dst", "table", "type"):
            _text(row[key], "route " + key)
        _check(type(row["dev"]) is str and type(row["gateway"]) is str, "Invalid route metadata")
        _check(str(IPv4Network(row["dst"])) == row["dst"], "Noncanonical route")
        if row["gateway"]:
            IPv4Address(row["gateway"])
    inv["routes"].sort(key=lambda row: tuple(row[k] for k in sorted(row)))
    _check(inv["routes"] and any(row["addresses"] for row in inv["interfaces"]),
           "Missing host routes or addresses")
    assigned = {row["name"] for row in inv["interfaces"] if row["addresses"]}
    for row in inv["networks"]:
        if row["name"].startswith("mpqemubr"):
            _check(row["name"] in assigned, "Missing IPv4 range for Multipass bridge " + row["name"])
    _check(type(inv["docker"]) is dict, "Missing Docker inventory")
    for socket, rows in inv["docker"].items():
        _check(re.fullmatch(r"/run/(?:user/[0-9]+/)?docker\.sock", socket), "Unexpected Docker socket")
        _rows({"docker": rows}, "docker", "name id subnets")
        _check(rows, "Empty network inventory on an observed Docker socket")
        _unique([row["id"] for row in rows], "Docker network id")
        for row in rows:
            _check(re.fullmatch("[0-9a-f]{64}", row["id"]), "Invalid Docker network ID")
            row["subnets"] = _unique(row["subnets"], "Docker prefix")
            for cidr in row["subnets"]:
                net = ip_network(cidr)
                _check(str(net) == cidr and net.prefixlen, "Invalid Docker prefix")
    return inv


def capacity(inv, resident_count, adding):
    """MemAvailable and filesystem free already exclude actual usage. CPU eligibility does not."""
    r, host = inv["resources"], inv["host"]
    shared = host["storage_device"] == host["evidence_device"]
    committed = sum(row["cpu"] for row in inv["instances"])
    disk, evidence = r["storage_free_bytes"], r["evidence_free_bytes"]
    if shared:
        disk = evidence = min(disk, evidence)
    available = {"cpu": max(0, r["eligible_cpu"] - committed),
                 "memory_bytes": r["available_memory_bytes"], "disk_bytes": disk,
                 "evidence_bytes": evidence}
    required = {key: unit * adding for key, unit in RESOURCES.items()}
    # Keep the full evidence reserve when admitting a replacement, even after 01's export.
    reserve = POLICY["evidence_bytes"]
    required["evidence_bytes"] = reserve if adding else 0
    if shared:
        required["disk_bytes"] += required["evidence_bytes"]
    ceilings = {key: available[key] // unit for key, unit in RESOURCES.items()}
    if shared:
        ceilings["disk_bytes"] = max(0, disk - reserve) // RESOURCES["disk_bytes"]
    if evidence < reserve:
        ceilings["evidence_bytes"] = 0
    ceiling = min(ceilings.values())
    reasons = [f"Insufficient {k}: need {v}, measured {available[k]}"
               for k, v in required.items() if available[k] < v]
    return {"result": "BLOCKED" if reasons else "PASS", "reasons": reasons,
            "resident": resident_count, "adding": adding, "shared_filesystem": shared,
            "required": required, "available": available, "committed_cpu": committed,
            "predicted_peak_ceiling": resident_count + ceiling,
            "limiting_resources": sorted(k for k, v in ceilings.items() if v == ceiling)}


def _prefixes(inv):
    for route in inv["routes"]:
        net = IPv4Network(route["dst"])
        if net.prefixlen:
            yield net, "route " + route["dev"]
    for row in inv["interfaces"]:
        for addr in row["addresses"]:
            yield IPv4Interface(addr).network, "interface " + row["name"]
    for vm in inv["instances"]:
        for addr in vm["ipv4"]:
            yield IPv4Network(addr), "Multipass " + vm["name"]
    for socket, rows in inv["docker"].items():
        for row in rows:
            for cidr in row["subnets"]:
                net = ip_network(cidr)
                if net.version == 4:
                    yield net, socket + " " + row["name"]


def _allocation(request, inv):
    n, cohort = request["n"], request["cohort"]
    pool = IPv4Network(request["pool"])
    excluded, free = [], []
    prefixes = [(net, label) for net, label in _prefixes(inv) if net.overlaps(pool)]
    for subnet in pool.subnets(new_prefix=24):
        conflicts = sorted({f"{label} {net}" for net, label in prefixes if net.overlaps(subnet)})
        if conflicts:
            excluded.append({"cidr": str(subnet), "conflicts": conflicts})
        else:
            free.append(str(subnet))
    reasons, slots = [], []
    if len(free) < n * 2:
        reasons.append(f"Pool exhaustion: need {n*2} free /24s, found {len(free)} in {pool}")
        return slots, excluded, reasons
    offline = IPv4Network(POLICY["offline_only"]).subnets(new_prefix=24)
    occupied = {r["name"] for key in ("networks", "interfaces") for r in inv[key]}
    occupied.update(row["name"] for rows in inv["docker"].values() for row in rows)
    vms = {vm["name"] for vm in inv["instances"]}
    for i in range(n):
        slot = f"{i+1:02d}"
        run = f"{cohort}-{slot}"
        vm = "snn-" + run
        names = {kind: vm + "-" + kind for kind in ("dmz", "backend")}
        if vm in vms:
            reasons.append("Multipass VM already exists: " + vm)
        for name in names.values():
            if name in occupied:
                reasons.append("Network already exists: " + name)
        slots.append({"slot": slot, "lab_id": "n-" + run, "run_id": run,
                      "vm_name": vm, "network_names": names, "evidence_path": "slots/" + slot,
                      "resources": RESOURCES.copy(), "dmz_cidr": free[2*i], "backend_cidr": free[2*i+1],
                      "neighbour_dmz_cidr": str(next(offline)), "neighbour_backend_cidr": str(next(offline))})
    return slots, excluded, reasons


def _plan(request, inventory, package_sha256, job_id, checked_utc):
    req, inv = parse_request(request), normalize(inventory)
    _check(re.fullmatch("[0-9a-f]{64}", _text(package_sha256, "executable pin")), "Invalid package digest")
    _check(str(UUID(job_id)) == job_id and UUID(job_id).version == 4, "Expected job UUID v4")
    _check(datetime.fromisoformat(checked_utc).tzinfo == timezone.utc, "Expected UTC inventory time")
    peak = POLICY["graduation_peak"] if req["mode"] == "graduation" else req["n"]
    admission = capacity(inv, 0, peak)
    slots, exclusions, reasons = _allocation(req, inv)
    plan = {"schema_version": 1, "source_commit": SOURCE_COMMIT, "package_sha256": package_sha256,
            "policy": deepcopy(POLICY), "request": req, "inventory": inv, "inventory_sha256": digest(inv),
            "peak": peak, "job_id": job_id, "checked_utc": checked_utc, "exclusions": exclusions,
            "allocation_sha256": digest(slots), "admission": admission,
            "slots": [dict(row, job_id=job_id) for row in slots]}
    reasons += admission["reasons"]
    if reasons:
        raise Blocked({**plan, "result": "BLOCKED", "reasons": reasons})
    plan["plan_sha256"] = digest(plan)
    return plan


def offline(request, inventory, package_sha256):
    """No host/filesystem probes. Only the UUID and timestamp vary for repeated inputs."""
    try:
        return _plan(request, inventory, package_sha256, str(uuid4()), datetime.now(timezone.utc).isoformat())
    except Blocked:
        raise
    except ValueError as error:
        raise Blocked({"result": "BLOCKED", "reasons": [str(error)]}) from error


def validate(plan):
    """Recompute the full envelope from trusted policy, executable and reviewed inventory."""
    actual = sha256(Path(sys.argv[0]).read_bytes()).hexdigest()
    try:
        expected = _plan(plan["request"], plan["inventory"], actual, plan["job_id"], plan["checked_utc"])
        _check(digest(plan) == digest(expected), "Plan, source, package or allocation digest mismatch")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("Malformed plan") from error


def reconcile(plan, inventory, resident, adding=0):
    """Replay expected observed deltas only. Caller separately verifies each owner's secret."""
    inv = normalize(inventory)
    baseline = plan["inventory"]
    for key in ("host", "networks", "interfaces", "routes", "docker"):
        _check(inv[key] == baseline[key], "Inventory drift in " + key)
    slots = {row["slot"]: row for row in plan["slots"]}
    ids = _unique(resident, "resident slot")
    _check(set(ids) <= slots.keys() and _count(adding, "adding") + len(ids) <= plan["peak"],
           "Invalid resident or admission count")
    names = {slots[slot]["vm_name"] for slot in ids}
    guests = [vm for vm in inv["instances"] if vm["name"] in names]
    _check([vm for vm in inv["instances"] if vm["name"] not in names] == baseline["instances"],
           "Inventory drift in unrelated or unexpected Multipass instances")
    _check(len(guests) == len(ids) and
           all(vm["state"] == "Running" and vm["cpu"] == RESOURCES["cpu"] for vm in guests),
           "Missing or changed resident VM")
    # Multipass may report guest Docker bridges along with its management
    # address. No guest may acquire an address reserved for another slot.
    reserved = [(IPv4Network(slot[key]), slot["vm_name"]) for slot in slots.values()
                for key in ("dmz_cidr", "backend_cidr")]
    for vm in guests:
        for address in vm["ipv4"]:
            _check(not any(owner != vm["name"] and IPv4Address(address) in net
                           for net, owner in reserved), "Resident IP overlaps another slot")
    report = capacity(inv, len(ids), adding)
    if report["reasons"]:
        raise Blocked(report)
    return report


# Live-only boundary. The caller holds the operator lock, supplies the fixed
# Docker reader's inherited descriptors and atomically reserves each cohort.
def fresh_root(request):
    job = _path(request["job_root"])
    home = Path.home().resolve(strict=True)
    _check(job.is_relative_to(home) and job != home and job.parent.resolve(strict=True) == job.parent,
           "Job must be directly under an existing unlinked directory in operator home")
    parent = job.parent.stat()
    _check(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
           and stat.S_IMODE(parent.st_mode) == 0o700, "Expected a private 0700 job parent")
    _check(not job.is_symlink() and not job.exists(), "Occupied job path")
    for ancestor in job.parents:
        _check(not (ancestor / "plan.json").exists(), "Job path is nested inside another job")
        if ancestor == home:
            break
    for sibling in job.parent.iterdir():
        if sibling.is_symlink() or not sibling.is_dir():
            continue
        previous = sibling / "plan.json"
        _check(not previous.is_symlink(), "Linked retained plan")
        if previous.is_file():
            data = json.loads(previous.read_text(encoding="utf-8"), object_pairs_hook=pairs_to_object)
            _check(type(data) is dict and type(data.get("request")) is dict
                   and "cohort" in data["request"], "Incomplete retained plan")
            _check(data["request"]["cohort"] != request["cohort"], "Reused cohort in retained job")
    return job


def _limits(cpu, memory, root=Path("/sys/fs/cgroup"), membership=Path("/proc/self/cgroup")):
    """Ubuntu unified hierarchy. Take the most restrictive quota along our path."""
    [group] = [line[3:] for line in membership.read_text().splitlines() if line.startswith("0::")]
    _check(group.startswith("/") and ".." not in Path(group).parts, "Cannot resolve CPU quotas")
    here = root / group.lstrip("/")
    _check(here.is_dir() and (root / "cgroup.controllers").is_file(), "Cannot read unified cgroup limits")
    while here != root:
        for name in ("cpu.max", "memory.max"):
            file = here / name
            if not file.exists():
                continue
            fields = file.read_text().split()
            if fields[0] == "max":
                continue
            if name == "cpu.max":
                cpu = min(cpu, int(fields[0]) // int(fields[1]))
            else:
                used = int((here / "memory.current").read_text())
                memory = min(memory, max(0, int(fields[0]) - used))
        here = here.parent
    return cpu, memory


def _device(path):
    dev = path.stat().st_dev
    return f"{os.major(dev)}:{os.minor(dev)}"


def _storage(path, probe, mountinfo=Path("/proc/self/mountinfo")):
    """The snap vault may be root-only. Verify its backing mount without walking the vault."""
    mounts = []
    for line in mountinfo.read_text().splitlines():
        fields = line.split()
        point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4]))
        mounts.append((point, fields[2]))
    matches = [(mount, dev) for mount, dev in mounts if path.is_relative_to(mount)]
    selected, device = max(matches, key=lambda pair: len(pair[0].parts))
    _check(selected == probe and _device(probe) == device and
           all(dev == device for mount, dev in mounts if mount.is_relative_to(path)),
           "Ambiguous Multipass backing filesystem, verify MULTIPASS_STORAGE")
    return device


def _instances(rows):
    result = []
    for row in rows:
        name, state = row["name"], row["state"]
        _check(re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", name), "Unsupported instance name")
        cpu = 0
        if state == "Running":
            errors = []
            value = preflight.probe(["multipass", "get", f"local.{name}.cpus"], errors,
                                    "Cannot measure existing VM CPU commitments")
            _check(not errors and value and value.isdecimal(), f"Missing CPU count for {name}")
            cpu = int(value)
        result.append({"name": name, "state": state, "ipv4": row["ipv4"], "cpu": cpu})
    return result


def _boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


AUDIT = {}

def _live(job):
    snapshot = preflight.collect(None, job.parent, ranges=(), check_resources=False)
    _check(not snapshot["errors"], "Incomplete inventory: " + " | ".join(snapshot["errors"]))
    AUDIT.update({k:snapshot.get(k) for k in ("virtualisation","versions","os","driver")})
    raw, resources = snapshot["raw"], snapshot["resources"]
    instances = _instances(raw["instances"]["list"])
    networks = [{"name": row["name"], "type": row["type"]} for row in raw["networks"]["list"]]
    routes, interfaces = [], []
    for row in raw["routes"]:
        dst = "0.0.0.0/0" if row["dst"] == "default" else str(IPv4Network(row["dst"], strict=False))
        routes.append({"dst": dst, "dev": row.get("dev", ""), "gateway": row.get("gateway", ""),
                       "table": str(row.get("table", "main")), "type": row.get("type", "unicast")})
    for row in raw["addresses"]:
        addresses = []
        for addr in row["addr_info"]:
            _check(addr["family"] == "inet", "Expected explicit IPv4 interface addresses")
            addresses.append(f"{addr['local']}/{addr['prefixlen']}")
        interfaces.append({"name": row["ifname"], "addresses": addresses})
    docker = {key: value["networks"] for key, value in raw.items() if key.endswith("/docker.sock")}
    storage, mount = _path(resources["storage_path"]), Path(resources["disk_probe_path"])
    storage_device = _storage(storage, mount)
    evidence = job if job.exists() else job.parent
    cpu, memory = _limits(resources["available_cpu"], resources["available_memory_bytes"])
    versions = snapshot["versions"]
    host = {"name": snapshot["host"], "boot_id": _boot_id(),
            "os": snapshot["os"]["ID"], "release": snapshot["os"]["VERSION_ID"],
            "architecture": snapshot["architecture"], "kernel": snapshot["kernel"],
            "driver": snapshot["driver"], "python": versions["python"],
            "multipass": " ".join(versions["multipass"].split()), "storage_path": str(storage),
            "storage_mount": str(mount), "storage_device": storage_device, "evidence_device": _device(evidence)}
    measured = {"eligible_cpu": cpu, "available_memory_bytes": memory,
                "storage_free_bytes": resources["available_disk_bytes"],
                "evidence_free_bytes": shutil.disk_usage(evidence).free}
    return normalize({"schema_version": 1, "host": host, "instances": instances, "networks": networks,
                      "routes": routes, "interfaces": interfaces, "docker": docker, "resources": measured})


def collect(job_root):
    try:
        return _live(Path(job_root))
    except (AttributeError, IndexError, KeyError, TypeError, OSError, ZeroDivisionError) as error:
        raise ValueError(f"Incomplete host inventory: {error}") from error


def create(request, package_sha256):
    req = None
    try:
        req = parse_request(request)
        job = fresh_root(req)
        inventory = collect(job)
    except (ValueError, OSError) as error:
        raise Blocked({"request": req, "result": "BLOCKED", "reasons": [str(error)]}) from error
    return offline(req, inventory, package_sha256)


def observe(plan):
    return collect(plan["request"]["job_root"])


def recheck(plan, resident, adding):
    validate(plan)
    inventory = observe(plan)
    reconcile(plan, inventory, resident, adding)
    return inventory
