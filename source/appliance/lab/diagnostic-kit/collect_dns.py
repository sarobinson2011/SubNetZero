#!/usr/bin/env python3
"""Collect a qualified DNS failure and its healthy controls."""

import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True
KIT = Path(__file__).resolve().parent
NAME = "database.subnetzero.test"
PHASES = ("baseline", "fault", "recovery")

spec = importlib.util.spec_from_file_location("labtools", KIT / "tools" / "SubNetZero-Denial.py")
labtools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(labtools)
DOCKER = labtools.DOCKER


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage_lab(work):
    lab = labtools.stage_lab(KIT / "vn-lab", work)
    overlay = lab / "dns-overlay"
    overlay.mkdir()
    (overlay / "state").mkdir()
    shutil.copyfile(KIT / "tools" / "dns_app.py", overlay / "dns_app.py")
    original = '    command: ["python3", "-u", "/opt/vn/app.py"]\n'
    replacement = (
        '    command: ["python3", "-B", "-u", "/opt/vn/dns_app.py"]\n'
        '    volumes:\n'
        '      - ./dns-overlay/dns_app.py:/opt/vn/dns_app.py:ro\n'
        '      - ./dns-overlay/state:/opt/vn/dns-state:ro\n'
    )
    path = lab / "docker-compose.yml"
    compose = path.read_text()
    require(compose.count(original) == 1, "Qualified web entrypoint differed")
    path.write_text(compose.replace(original, replacement))
    for resource in (overlay, overlay / "state"):
        resource.chmod(0o755)
    (overlay / "dns_app.py").chmod(0o644)
    set_mode(overlay / "state", "present")
    return lab


def set_mode(state, value):
    with tempfile.NamedTemporaryFile(dir=state, delete=False) as temporary:
        temporary.write(value.encode("ascii"))
        path = Path(temporary.name)
    path.chmod(0o644)
    path.replace(state / "mode")


def begin_capture(compose):
    web = labtools.output(*compose, "ps", "--quiet", "web")
    observer = labtools.output(*compose, "ps", "--quiet", "observer")
    image = labtools.output(*DOCKER, "inspect", "--format", "{{.Image}}", observer)
    return labtools.output(
        *DOCKER, "run", "--detach", "--pull", "never", "--network", f"container:{web}",
        "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "SETGID",
        "--security-opt", "no-new-privileges", "--memory", "64m", image,
        "tcpdump", "-Z", "root", "-nn", "-i", "any", "-p", "--immediate-mode", "-U", "-s", "0",
        "-c", "512", "-w", "/tmp/denial.pcap", "ip and (udp port 1053 or (tcp and (port 8080 or port 5432)))",
    )


def save_capture(capture, work):
    # The qualified exporter streams the capture from the stopped helper.
    labtools.save_capture(capture, work)
    (work / "denial.pcap").rename(work / "dns.pcap")


def phase_requests(compose, phase):
    observations = {}
    for path in ("health", "items"):
        result = labtools.request(compose, phase, path)
        expected = (200, {"status": "ok"}) if path == "health" else (
            (503, {"error": "database unavailable"}) if phase == "fault" else (200, labtools.ITEMS)
        )
        require((result["status"], result["body"]) == expected, f"{phase} /{path}: unexpected HTTP observation")
        require(0 <= result["seconds"] <= 8, f"{phase} /{path}: exceeded 8 seconds")
        observations[path] = result
    return observations


def direct_ip_probe(compose):
    started = time.time()
    rows = labtools.output(
        *compose, "exec", "-T", "-e", f"PGHOST={NAME}", "-e", f"PGHOSTADDR={labtools.DATABASE}",
        "web", "psql", "-XqAtw", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", labtools.QUERY,
    )
    ended = time.time()
    require(rows.splitlines() == ["1\tnotebook", "2\tpencil"], "Direct-IP PostgreSQL control returned wrong rows")
    return {"destination": labtools.DATABASE, "started": started, "ended": ended, "items": labtools.ITEMS}


def save_logs(compose, work):
    with (work / "services.log").open("wb") as output:
        labtools.execute(*compose, "logs", "--timestamps", "--no-color", "web", "db",
                         stdout=output, stderr=subprocess.STDOUT)


def run_lab(work, prepare):
    lab = stage_lab(work)
    state = lab / "dns-overlay/state"
    log = work / "run.log"
    compose = (*DOCKER, "compose", "-p", "steve-vn", "-f", str(lab / "docker-compose.yml"),
               "--env-file", "/dev/null")
    labtools.confirm_down()
    if prepare:
        labtools.lab_command(lab, "prepare", log)
    image_info = json.loads(labtools.output(*DOCKER, "image", "inspect", "steve-vn-tools:1", "postgres:17-alpine"))
    dump(work / "environment.json", {
        "host": platform.node(), "kernel": platform.release(),
        "images": [{"id": image["Id"], "tags": image["RepoTags"]} for image in image_info],
    })

    capture = None
    observed = {}
    try:
        labtools.lab_command(lab, "start", log)
        db_started = labtools.psql_local(compose, "SELECT pg_postmaster_start_time()")
        capture = begin_capture(compose)
        labtools.capture_ready(capture)
        for phase in PHASES:
            set_mode(state, "absent" if phase == "fault" else "present")
            observed[phase] = phase_requests(compose, phase)
            dump(work / "requests.json", observed)
            labtools.record(f"{phase} /health HTTP 200, /items HTTP {observed[phase]['items']['status']}", log)
            if phase == "fault":
                probe = direct_ip_probe(compose)
                require((state / "mode").read_bytes() == b"absent", "NXDOMAIN state changed during direct-IP probe")
                require(labtools.psql_local(compose, "SELECT pg_postmaster_start_time()") == db_started,
                        "PostgreSQL restarted before the direct-IP control")
        db_finished = labtools.psql_local(compose, "SELECT pg_postmaster_start_time()")
        require(db_started == db_finished, "PostgreSQL restarted during the DNS exercise")
        dump(work / "postgres-control.json", {"before": db_started, "after": db_finished, "direct_ip": probe})
        save_capture(capture, work)
        labtools.lab_command(lab, "verify", log)
    finally:
        try:
            set_mode(state, "present")
            try:
                save_logs(compose, work)
            finally:
                if capture is not None:
                    if not (work / "dns.pcap").exists():
                        try:
                            save_capture(capture, work)
                        except (OSError, RuntimeError, subprocess.CalledProcessError, tarfile.TarError) as error:
                            labtools.record(f"Partial capture could not be retained: {error}", log)
                    labtools.execute(*DOCKER, "rm", "-f", capture, stdout=subprocess.DEVNULL)
        finally:
            capture_path = work / "dns.pcap"
            capture_hash = digest(capture_path) if capture_path.exists() else None
            labtools.lab_command(lab, "stop", log)
            labtools.confirm_down()
            if capture_hash:
                require(digest(capture_path) == capture_hash, "DNS capture changed during teardown")
    require(f"DNS NXDOMAIN for {NAME}" in (work / "services.log").read_text(),
            "Web service log is missing the matching DNS NXDOMAIN")
    labtools.record("PASS isolation, unchanged PostgreSQL start time, and teardown", log)
    return capture_hash
