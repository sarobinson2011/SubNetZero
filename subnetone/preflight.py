"""Read-only Ubuntu host qualification and evidence inventory."""
import http.client
import ipaddress
import inventory_access
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path

RANGES = ("172.28.231.0/24", "172.28.232.0/24")
GIB = 1024 ** 3


def probe(args, errors, remedy, *, parse=False):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors="replace", timeout=45, check=True)
        if not parse:
            return p.stdout.strip()
        value = json.loads(p.stdout)
        if not isinstance(value, (dict, list)):
            raise ValueError("expected an inventory object or array")
        return value
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        errors.append(f"{' '.join(args)} failed: {str(detail).strip()}. {remedy}")
        return None


def inventory():
    errors = []
    raw = {}
    for key, args, remedy in (
        ("instances", ["multipass", "list", "--format", "json"], "Check the Multipass daemon and client access."),
        ("networks", ["multipass", "networks", "--format", "json"], "Check Multipass network enumeration."),
        ("routes", ["ip", "-j", "-4", "route", "show", "table", "all"], "Install iproute2 and check host routes."),
        ("addresses", ["ip", "-j", "-4", "addr", "show"], "Install iproute2 and check host addresses."),
    ):
        raw[key] = probe(args, errors, remedy, parse=True)

    result = {"errors": errors, "raw": raw, "instances": [], "networks": [], "ranges": []}
    ranges = set()
    try:
        for key in ("instances", "networks"):
            if raw[key] is not None:
                result[key] = sorted(row["name"] for row in raw[key]["list"])
        for row in raw["routes"] or []:
            dst = row.get("dst", "default")
            if dst not in ("default", "0.0.0.0/0"):
                ranges.add(str(ipaddress.ip_network(dst, strict=False)))
        for row in raw["addresses"] or []:
            for addr in row["addr_info"]:
                ranges.add(str(ipaddress.ip_network((addr["local"], addr["prefixlen"]), strict=False)))
        # Bridges belonging to stopped Docker workloads can have no visible route.
        # Inspect local Docker sockets only; never follow a remote Docker context.
        for socket, uid in (("/run/docker.sock", 0), (f"/run/user/{os.getuid()}/docker.sock", os.getuid())):
            try:
                Path(socket).lstat()
            except FileNotFoundError:
                continue
            rows, method = inventory_access.snapshot(socket, uid)
            raw[socket] = {"method": method, "networks": rows}
            for row in rows:
                for subnet in row["subnets"]:
                    ranges.add(str(ipaddress.ip_network(subnet, strict=False)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        errors.append(f"Could not parse the host inventory ({exc}); check the tool versions and formats.")
    result["ranges"] = sorted(ranges)
    return result


def collect(name, output_dir, *, ranges=RANGES, check_resources=True):
    snapshot = inventory()
    errors = snapshot["errors"]
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    snapshot.update(os=release, kernel=platform.release(), architecture=platform.machine(),
                    host=platform.node(), controller=name, requested_ranges=list(ranges),
                    output_dir=str(Path(output_dir).resolve()))
    if release.get("ID") != "ubuntu":
        errors.append("A clean Ubuntu operator environment is required; use an Ubuntu host.")
    if sys.version_info < (3, 12):
        errors.append("The baseline requires Python 3.12 or later; use the Ubuntu 24.04 Python runtime.")
    versions = {"python": platform.python_version()}
    for tool, arg in (("multipass", "version"), ("ip", "-Version"), ("timeout", "--version"),
                      ("sha256sum", "--version")):
        versions[tool] = probe([tool, arg], errors, f"Install {tool} or restore its executable to PATH.")
    snapshot["versions"] = versions
    driver = probe(["multipass", "get", "local.driver"], errors, "Check Multipass daemon access.")
    snapshot["driver"] = driver
    if driver and driver.lower() != "qemu":
        errors.append(f"Multipass driver {driver!r} is outside the qualified QEMU/KVM setup; use a QEMU host.")
    if name in snapshot["instances"]:
        errors.append(f"VM {name!r} is already allocated; choose another lab identity and preserve the existing VM.")
    for existing in snapshot["ranges"]:
        overlaps = [net for net in ranges if ipaddress.ip_network(existing).version == 4
                    and ipaddress.ip_network(net).overlaps(ipaddress.ip_network(existing))]
        if overlaps:
            errors.append(f"Host range {existing} overlaps {', '.join(overlaps)}; use a host with free lab ranges.")
    try:
        cpuinfo = set(Path("/proc/cpuinfo").read_text().split())
        flags = sorted(cpuinfo & {"svm", "vmx"})
        nested = {}
        for module in ("kvm_intel", "kvm_amd"):
            setting = Path("/sys/module") / module / "parameters/nested"
            if setting.exists():
                nested[module] = setting.read_text().strip()
        device = Path("/dev/kvm")
        snapshot["virtualisation"] = {"cpu_flags": flags, "nested": nested,
                                      "kvm_character_device": device.exists() and stat.S_ISCHR(device.stat().st_mode)}
        if not (flags and snapshot["virtualisation"]["kvm_character_device"] and
                any(value.lower() in ("y", "1") for value in nested.values())):
            errors.append("Enable hardware virtualisation and KVM nesting on the Ubuntu host; check /dev/kvm and the active module's nested parameter.")
        mem_kib = int(next(row.split()[1] for row in Path("/proc/meminfo").read_text().splitlines()
                           if row.startswith("MemAvailable:")))
        disk_path = Path(os.getenv("MULTIPASS_STORAGE") or "/var/snap/multipass/common/data/multipassd")
        # Snap's private data directories may be root-only. Probe their backing
        # mount, which also handles dedicated mounts below /var/snap/multipass.
        mounts = [Path(row.split()[4].replace(r"\040", " "))
                  for row in Path("/proc/self/mountinfo").read_text().splitlines()]
        mountpoint = max((m for m in mounts if disk_path == m or m in disk_path.parents),
                         key=lambda m: len(m.parts))
        disk = shutil.disk_usage(mountpoint).free
        cpus = len(os.sched_getaffinity(0))
        snapshot["resources"] = {"available_cpu": cpus, "available_memory_bytes": mem_kib * 1024,
                                 "available_disk_bytes": disk, "disk_probe_path": str(mountpoint), "storage_path": str(disk_path),
                                 "requirements": {"cpu": 2, "memory_bytes": 4 * GIB, "disk_bytes": 24 * GIB}}
        if check_resources and (cpus < 2 or mem_kib * 1024 < 4 * GIB or disk < 24 * GIB):
            errors.append(f"Host has {cpus} CPUs, {mem_kib * 1024} available memory bytes and {disk} free bytes at {disk_path}; free at least 2 CPUs, 4 GiB RAM and 24 GiB disk for the controller.")
    except (AttributeError, OSError, ValueError, StopIteration) as exc:
        errors.append(f"Cannot qualify host virtualisation or resources: {exc}. Check Linux procfs, sysfs and Multipass storage.")
    return snapshot
