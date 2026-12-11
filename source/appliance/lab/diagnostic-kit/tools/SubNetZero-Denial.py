#!/usr/bin/env python3
"""Distinguish a deliberate PostgreSQL policy denial from a database outage."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time

DOCKER = ("sudo", "-n", "docker", "--host", "unix:///var/run/docker.sock")
V2_MANIFEST = "87f6c93f4c5fda06488051cc0b2e6c5e15b0c568739d4b0088f72abf99091680"
OUTAGE_CAPTURE = "8f714d9fcb6c1f8bc8557aab88fa4e58c68a3200671ca8dbd448244e168c2138"
PROJECT_FILTER = "label=com.docker.compose.project=steve-vn"
BRIDGES = ("br-vn-dmz", "br-vn-db")
WEB = "172.28.231.10"
WEB_INTERNAL = "172.28.232.10"
DATABASE = "172.28.232.20"
QUERY = "SELECT id, label FROM lab_items ORDER BY id"
REJECTION = f'pg_hba.conf rejects connection for host "{WEB_INTERNAL}"'
ALLOW_RULE = b"host    vn    vn_reader  172.28.232.10/32        scram-sha-256"
DENY_RULE = b"host    vn    vn_reader  172.28.232.10/32        reject"
ITEMS = [{"id": 1, "label": "notebook"}, {"id": 2, "label": "pencil"}]
SOURCES = ("README.md", "docker-compose.yml", "isolation.py", "vn.sh", "SHA256SUMS",
           "db/pg_hba.conf", "db/seed.sql", "src/Dockerfile", "src/app.py")
PHASES = ("baseline", "denial", "recovery")
ARTIFACTS = ("denial.pcap", "packets.txt", "requests.json", "services.log", "policy.json",
             "comparison.json", "run.log")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def execute(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return execute(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def confirm_down():
    containers = output(*DOCKER, "ps", "-aq", "--filter", PROJECT_FILTER)
    networks = output(*DOCKER, "network", "ls", "-q", "--filter", PROJECT_FILTER)
    links = json.loads(output("ip", "-j", "link", "show"))
    live_bridges = {link["ifname"] for link in links}.intersection(BRIDGES)
    require(not (containers or networks or live_bridges), "SubNetZero resources are still present")


def record(line, log):
    entry = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {line}"
    print(entry, flush=True)
    with log.open("a", encoding="utf-8") as stream:
        stream.write(entry + "\n")


def lab_command(lab, command, log):
    result = subprocess.run(
        ("sudo", "-n", "bash", str(lab / "vn.sh"), command),
        cwd=lab,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    record(f"vn.sh {command} exited {result.returncode}\n{result.stdout.rstrip()}", log)
    result.check_returncode()


def request(compose, phase, path):
    started = time.time()
    text = output(
        *compose, "exec", "-T", "observer", "curl", "--noproxy", "*",
        "--silent", "--show-error", "--connect-timeout", "2", "--max-time", "8",
        "--write-out", "\n%{http_code} %{time_total}", f"http://{WEB}:8080/{path}",
    )
    ended = time.time()
    body, meta = text.rsplit("\n", 1)
    status, elapsed = meta.split()
    return {
        "phase": phase, "path": path, "status": int(status), "seconds": float(elapsed),
        "body": json.loads(body), "started": started, "ended": ended,
    }


def validate_response(item):
    phase, path = item["phase"], item["path"]
    if path == "health":
        expected = (200, {"status": "ok"})
    elif phase == "denial":
        expected = (503, {"error": "database unavailable"})
    else:
        expected = (200, ITEMS)
    require((item["status"], item["body"]) == expected, f"{phase} /{path}: unexpected response {item}")
    require(0 <= item["seconds"] <= 8, f"{phase} /{path}: exceeded 8 seconds")


def capture_ready(capture):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        logs = execute(*DOCKER, "logs", capture, capture_output=True, text=True)
        if "listening on any" in logs.stderr + logs.stdout:
            return
        time.sleep(0.2)
    raise RuntimeError(f"Packet capture never became ready: {logs.stdout}{logs.stderr}")


def save_capture(capture, evidence):
    execute(*DOCKER, "stop", "--signal", "SIGINT", "--time", "5", capture, stdout=subprocess.DEVNULL)
    state = output(*DOCKER, "inspect", "--format", "{{.State.ExitCode}}", capture)
    require(state == "0", f"tcpdump exited with status {state}")
    data = execute(*DOCKER, "cp", f"{capture}:/tmp/denial.pcap", "-", stdout=subprocess.PIPE).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        files = [member for member in archive.getmembers() if member.isfile()]
        require(len(files) == 1, "Expected one file in capture export")
        with archive.extractfile(files[0]) as stream:
            (evidence / "denial.pcap").write_bytes(stream.read())


def frames_in(decoded, item):
    headers = list(re.finditer(r"^(\d+\.\d+) ", decoded, re.MULTILINE))
    frames = []
    for index, match in enumerate(headers):
        if item["started"] <= float(match[1]) <= item["ended"]:
            end = headers[index + 1].start() if index + 1 < len(headers) else len(decoded)
            frames.append(decoded[match.end():end])
    return frames


def require_wire_status(frames, status):
    require(
        any(f"{WEB}.8080 > " in frame and re.search(rf"HTTP/1\.[01] {status}\b", frame)
            for frame in frames),
        f"Capture did not show HTTP {status} in the request window",
    )


def denial_flow(frames):
    peer = f"{DATABASE}.5432"
    packets = []
    for frame in frames:
        match = re.search(r"\bIP ([\d.]+) > ([\d.]+): Flags \[([^\]]+)\]", frame.splitlines()[0])
        if match:
            packets.append((*match.groups(), frame))

    for index, (client, server, flags, _) in enumerate(packets):
        if server != peer or flags != "S" or client.rsplit(".", 1)[0] != WEB_INTERNAL:
            continue
        flow = [p for p in packets[index:] if p[:2] in ((client, peer), (peer, client))]
        expected = [(client, peer, "S"), (peer, client, "S."), (client, peer, ".")]
        if [p[:3] for p in flow[:3]] != expected:
            continue
        require(any(src == peer and REJECTION in frame for src, _, _, frame in flow[3:]),
                "Database completed TCP but no explicit policy rejection was captured on that flow")
        require(not any(QUERY in frame for _, _, _, frame in flow), "SQL ran on the denied flow")
        return
    raise RuntimeError("No complete database TCP handshake from the web app during policy denial")


def compare_outage(evidence):
    execute("sha256sum", "-c", "SHA256SUMS", cwd=evidence)
    require(digest(evidence / "outage.pcap") == OUTAGE_CAPTURE, "Outage capture is not the accepted reference")
    requests = json.loads((evidence / "requests.json").read_text())
    outage = [item for item in requests if item["phase"] == "outage" and item["path"] == "items"]
    require(len(outage) == 1 and outage[0]["status"] == 503, "Reference outage HTTP 503 is missing")
    require("PostgreSQL stopped" in (evidence / "run.log").read_text(), "Reference stop event is missing")
    frames = frames_in((evidence / "packets.txt").read_text(), outage[0])
    require_wire_status(frames, 503)
    require(not any(REJECTION in frame or QUERY in frame for frame in frames),
            "The accepted outage unexpectedly shows a PostgreSQL query or policy rejection")
    return {
        "outage_capture_sha256": OUTAGE_CAPTURE,
        "outage_http_status": 503,
        "outage_postgresql_stopped": True,
        "outage_web_source_policy_rejection_seen": False,
        "denial_http_status": 503,
        "denial_postgresql_running": True,
        "denial_web_source_policy_rejection_seen": True,
    }


def verify_evidence(evidence, outage):
    observations = json.loads((evidence / "requests.json").read_text())
    require(
        [(item["phase"], item["path"]) for item in observations]
        == [(phase, path) for phase in PHASES for path in ("health", "items")],
        "Expected six requests in baseline, denial and recovery order",
    )
    decoded = (evidence / "packets.txt").read_text()
    for item in observations:
        validate_response(item)
        frames = frames_in(decoded, item)
        require_wire_status(frames, item["status"])
        if item["path"] != "items":
            continue
        sql_seen = any(f"> {DATABASE}.5432:" in frame and QUERY in frame for frame in frames)
        if item["phase"] == "denial":
            require(not sql_seen, "A seeded SQL query was captured during policy denial")
            denial_flow(frames)
        else:
            require(sql_seen, f"Missing seeded SQL query during {item['phase']}")

    policy = json.loads((evidence / "policy.json").read_text())
    require([item["phase"] for item in policy] == list(PHASES), "Missing PostgreSQL policy states")
    require(len({item["postmaster_started"] for item in policy}) == 1, "PostgreSQL restarted")
    require(len({item["config_loaded"] for item in policy}) == 3, "Expected two distinct policy reloads")
    require([item["method"] for item in policy] == ["scram-sha-256", "reject", "scram-sha-256"],
            "Observed HBA method does not match the exercise")
    logs = (evidence / "services.log").read_text()
    require(any(REJECTION in line and "FATAL" in line for line in logs.splitlines()),
            "Missing PostgreSQL FATAL rejection for the web app in the service log")
    require(re.search(r'"GET /items HTTP/1\.[01]" 503', logs), "Missing web access log for HTTP 503")
    require(logs.count(f"statement: {QUERY}") >= 2, "Missing successful SELECT entries in PostgreSQL logs")

    comparison = compare_outage(outage)
    comparison["denial_capture_sha256"] = digest(evidence / "denial.pcap")
    return comparison


def psql_local(compose, query):
    return output(*compose, "exec", "-T", "-e", "PGOPTIONS=-c log_statement=none", "db",
                  "gosu", "postgres", "psql", "-XAtw", "-F", "|", "-v", "ON_ERROR_STOP=1",
                  "-U", "postgres", "-d", "vn", "-c", query)


def policy_state(compose):
    started, loaded = psql_local(compose, "SELECT pg_postmaster_start_time(), pg_conf_load_time()").split("|")
    return started, loaded


def set_policy(compose, hba, contents, method, previous):
    require(hba.read_bytes() != contents, "Expected the temporary HBA rule to change")
    # Rewrite the bound file in place so the read-only container mount sees the update.
    with hba.open("wb") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())
    require(psql_local(compose, "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL") == "0",
            "PostgreSQL rejected the edited HBA syntax")
    query = ("SELECT auth_method FROM pg_hba_file_rules "
             "WHERE address = '172.28.232.10' AND database = ARRAY['vn'] "
             "AND user_name = ARRAY['vn_reader']")
    require(psql_local(compose, query) == method, f"Expected on-disk HBA method {method}")
    require(psql_local(compose, "SELECT pg_reload_conf()") == "t", "PostgreSQL did not accept the reload signal")
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        state = policy_state(compose)
        require(state[0] == previous[0], "PostgreSQL restarted while reloading policy")
        if state[1] != previous[1]:
            return state
        time.sleep(0.2)
    raise RuntimeError("PostgreSQL did not report a new configuration load time")


def stage_lab(source, evidence):
    require(digest(source / "SHA256SUMS") == V2_MANIFEST, "Source is not the qualified v2 manifest")
    lab = evidence / "vn-lab"
    for name in SOURCES:
        target = lab / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)
    execute("sha256sum", "-c", "SHA256SUMS", cwd=lab)
    return lab


def begin_capture(compose):
    web = output(*compose, "ps", "--quiet", "web")
    observer = output(*compose, "ps", "--quiet", "observer")
    image = output(*DOCKER, "inspect", "--format", "{{.Image}}", observer)
    return output(
        *DOCKER, "run", "--detach", "--pull", "never", "--network", f"container:{web}",
        "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "SETGID",
        "--security-opt", "no-new-privileges", "--memory", "64m", image,
        "tcpdump", "-Z", "root", "-nn", "-i", "any", "-p", "--immediate-mode", "-U", "-s", "0",
        "-c", "512", "-w", "/tmp/denial.pcap", "ip and tcp and (port 8080 or port 5432)",
    )


def cleanup(compose, lab, evidence, capture):
    log = evidence / "run.log"
    try:
        with (evidence / "services.log").open("wb") as logs:
            subprocess.run((*compose, "logs", "--timestamps", "--no-color", "web", "db"),
                           stdout=logs, stderr=subprocess.STDOUT)
        if capture:
            if not (evidence / "denial.pcap").exists():
                try:
                    save_capture(capture, evidence)
                except (OSError, RuntimeError, subprocess.CalledProcessError, tarfile.TarError) as error:
                    record(f"Could not retain partial capture: {error}", log)
            execute(*DOCKER, "rm", "-f", capture, stdout=subprocess.DEVNULL)
    finally:
        before = {name: digest(evidence / name) for name in ARTIFACTS
                  if name != "run.log" and (evidence / name).is_file()}
        lab_command(lab, "stop", log)
        confirm_down()
        for name, expected in before.items():
            require(digest(evidence / name) == expected, f"{name} changed during teardown")


def run(source, outage):
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ.pop("COMPOSE_PROFILES", None)
    compare_outage(outage)
    confirm_down()
    evidence = Path(tempfile.mkdtemp(prefix="subnetzero-denial-", dir=source.parent))
    log = evidence / "run.log"
    record(f"Evidence directory {evidence}", log)
    lab = stage_lab(source, evidence)
    hba = lab / "db/pg_hba.conf"
    original = hba.read_bytes()
    require(original.count(ALLOW_RULE) == 1, "The qualified web application allow rule is missing or ambiguous")
    denied = original.replace(ALLOW_RULE, DENY_RULE)
    compose = (*DOCKER, "compose", "-p", "steve-vn", "-f", str(lab / "docker-compose.yml"),
               "--env-file", "/dev/null")

    capture = None
    observations, policy = [], []
    try:
        lab_command(lab, "start", log)
        capture = begin_capture(compose)
        capture_ready(capture)
        state = policy_state(compose)

        for phase in PHASES:
            method = "reject" if phase == "denial" else "scram-sha-256"
            if phase != "baseline":
                contents = denied if phase == "denial" else original
                state = set_policy(compose, hba, contents, method, state)
            policy.append(dict(phase=phase, method=method, postmaster_started=state[0], config_loaded=state[1]))
            (evidence / "policy.json").write_text(json.dumps(policy, indent=2) + "\n")
            record(f"{phase} policy {method}. PostgreSQL start time {state[0]}", log)
            for path in ("health", "items"):
                result = request(compose, phase, path)
                observations.append(result)
                (evidence / "requests.json").write_text(json.dumps(observations, indent=2) + "\n")
                validate_response(result)
                record(f'{phase} /{path} HTTP {result["status"]} in {result["seconds"]:.3f}s', log)

        require(psql_local(compose, "SELECT pg_postmaster_start_time()") == policy[0]["postmaster_started"],
                "PostgreSQL restarted between the policy checks")
        save_capture(capture, evidence)
        with (evidence / "denial.pcap").open("rb") as source_pcap, (evidence / "packets.txt").open("wb") as decoded:
            execute(*compose, "exec", "-T", "observer", "tcpdump", "-nntt", "-A", "-r", "-",
                    stdin=source_pcap, stdout=decoded)
        lab_command(lab, "verify", log)
    finally:
        try:
            if hba.read_bytes() != original:
                hba.write_bytes(original)
        finally:
            cleanup(compose, lab, evidence, capture)

    comparison = verify_evidence(evidence, outage)
    (evidence / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n")
    record("Both HTTP failures returned 503. Only the policy denial capture shows a live PostgreSQL rejection.", log)
    record("Confirmed both bridges and all lab containers were removed and the captured evidence survived teardown", log)
    (evidence / "SHA256SUMS").write_text("".join(f"{digest(evidence / name)}  {name}\n" for name in ARTIFACTS))
    execute("sha256sum", "-c", "SHA256SUMS", cwd=evidence)
    print(f"DENIAL SLICE PASS\nEvidence: {evidence}\nCapture SHA-256: {comparison['denial_capture_sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "verify"))
    parser.add_argument("path", type=Path, help="qualified v2 lab for run, denial evidence for verify")
    parser.add_argument("outage", type=Path, help="accepted outage evidence directory")
    args = parser.parse_args()
    try:
        path, outage = args.path.resolve(), args.outage.resolve()
        if args.command == "run":
            run(path, outage)
        else:
            execute("sha256sum", "-c", "SHA256SUMS", cwd=path)
            require(verify_evidence(path, outage) == json.loads((path / "comparison.json").read_text()),
                    "Saved comparison differs from the evidence")
            print("DENIAL EVIDENCE PASS")
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"FAIL: exit {error.returncode} from {shlex.join(error.cmd)}") from None
    except (OSError, RuntimeError, ValueError, KeyError, tarfile.TarError) as error:
        raise SystemExit(f"FAIL: {error}") from None


if __name__ == "__main__":
    main()
