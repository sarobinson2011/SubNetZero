#!/usr/bin/env python3
"""Collect the qualified SubNetZero database diagnostic cases."""

from contextlib import contextmanager, nullcontext
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time

KIT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def load_tool(name, filename):
    spec = importlib.util.spec_from_file_location(name, KIT / "tools" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


labtools = load_tool("denial_tools", "SubNetZero-Denial.py")
packets_tool = load_tool("packet_tools", "SubNetZero-Triage.py")
DOCKER = labtools.DOCKER
HOLDER_NAME = "subnetzero_blind_lock"
READER_ROLE = "ALTER ROLE vn_reader IN DATABASE vn"
DENIAL_REJECTION = labtools.REJECTION
WEB_DATABASE = labtools.WEB_INTERNAL


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def read_pg_errors(payload):
    # A PostgreSQL message consists of a type and a length that includes the length field.
    offset = 0
    while len(payload) - offset >= 5:
        end = offset + 1 + int.from_bytes(payload[offset + 1:offset + 5], "big")
        if not (offset + 5 <= end <= len(payload)):
            break
        body = payload[offset + 5:end]
        if payload[offset:offset + 1] == b"E" and body.endswith(b"\x00\x00"):
            fields = {field[:1]: field[1:] for field in body[:-1].split(b"\x00") if field}
            code = fields.get(b"C", b"")
            if re.fullmatch(rb"[0-9A-Z]{5}", code) and fields.get(b"M"):
                yield code.decode("ascii"), fields[b"M"].decode("utf-8", errors="replace")
        offset = end


def wire_facts(pcap, observation):
    frames = [
        (index, packet) for index, packet in enumerate(packets_tool.read_capture(pcap), 1)
        if observation["started"] <= packet.time <= observation["ended"]
    ]
    http_status = str(observation["status"]).encode()
    http_packet = next((index for index, packet in frames
                        if packet.source == packets_tool.WEB_HTTP and
                        re.search(rb"HTTP/1\.[01] " + http_status + rb"\b", packet.payload)), None)
    require(http_packet is not None, "Packet capture has no HTTP status for the /items request")
    result = {"http_items_packet": http_packet, "database_tcp_open": False,
              "seeded_query_on_wire": False, "sql_packet": None, "postgres_errors": []}
    server = packets_tool.DATABASE
    clients = {
        packet.source for _, packet in frames
        if packet.destination == server and packet.source[0] == WEB_DATABASE and packet.flags & 0x17 == 2
    }
    for client in sorted(clients):
        flow = [(index, packet) for index, packet in frames
                if (packet.source, packet.destination) in ((client, server), (server, client))]
        expected = [(client, 2), (server, 18), (client, 16)]
        flags = [(packet.source, packet.flags & 0x17) for _, packet in flow[:3]]
        if flags != expected:
            continue
        result["database_tcp_open"] = True
        for index, packet in flow[3:]:
            if packet.source == client and packets_tool.QUERY in packet.payload:
                result["seeded_query_on_wire"] = True
                result["sql_packet"] = index
            if packet.source == server:
                result["postgres_errors"].extend(
                    {"sqlstate": code, "message": message, "packet": index}
                    for code, message in read_pg_errors(packet.payload)
                )
    return result


def log_time(line):
    try:
        return datetime.fromisoformat(line.split(" ", 1)[0]).timestamp()
    except ValueError:
        return None


def public_logs(db_lines, web_lines, since, until):
    signals = ("database system is shut down", "cancelling statement due to statement timeout",
               "canceling statement due to statement timeout", DENIAL_REJECTION)
    logs = []
    for source, lines in (("postgresql", db_lines), ("web", web_lines)):
        for line in lines.splitlines():
            timestamp = log_time(line)
            matches = any(signal in line for signal in signals) if source == "postgresql" else '" 503 ' in line
            if timestamp is not None and since <= timestamp <= until and matches:
                logs.append({"source": source, "line": line})
    return logs


def get_logs(container):
    return subprocess.run((*DOCKER, "logs", "--timestamps", container), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


@contextmanager
def database_timeout(compose):
    labtools.psql_local(compose, READER_ROLE + " SET statement_timeout = '750ms'")
    command = (
        *compose, "exec", "-T", "-e", f"PGAPPNAME={HOLDER_NAME}", "db", "gosu", "postgres",
        "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "vn",
    )
    holder = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
    try:
        holder.stdin.write("BEGIN;\nLOCK TABLE lab_items IN ACCESS EXCLUSIVE MODE;\n")
        holder.stdin.flush()
        lock_query = (
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid "
            f"WHERE a.application_name='{HOLDER_NAME}' AND l.relation='lab_items'::regclass "
            "AND l.mode='AccessExclusiveLock' AND l.granted)"
        )
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            require(holder.poll() is None, "The synthetic lock holder exited before acquiring the lock")
            if labtools.psql_local(compose, lock_query) == "t":
                break
            time.sleep(0.15)
        else:
            raise RuntimeError("The synthetic lock holder did not acquire the test table lock")
        yield
    finally:
        try:
            if holder.poll() is None:
                holder.stdin.write("ROLLBACK;\n")
                holder.stdin.close()
                try:
                    require(holder.wait(timeout=5) == 0, "The synthetic lock holder did not exit cleanly")
                except subprocess.TimeoutExpired:
                    holder.kill()
                    holder.wait()
                    raise RuntimeError("The synthetic lock holder timed out during cleanup") from None
        finally:
            labtools.psql_local(compose, READER_ROLE + " RESET statement_timeout")


@contextmanager
def database_denial(compose, lab):
    hba = lab / "db/pg_hba.conf"
    original = hba.read_bytes()
    require(original.count(labtools.ALLOW_RULE) == 1, "Expected exactly one qualified application allow rule")
    try:
        initial = labtools.policy_state(compose)
        state = labtools.set_policy(compose, hba, original.replace(labtools.ALLOW_RULE, labtools.DENY_RULE),
                                    "reject", initial)
        yield
        labtools.set_policy(compose, hba, original, "scram-sha-256", state)
    finally:
        if hba.read_bytes() != original:
            hba.write_bytes(original)


@contextmanager
def database_stop(compose, db):
    labtools.execute(*compose, "stop", "--timeout", "5", "db", stdout=subprocess.DEVNULL)
    require(labtools.output(*DOCKER, "inspect", "--format", "{{.State.Running}}", db) == "false",
            "The database container did not stop")
    yield
    labtools.execute(*compose, "start", "--wait", "--wait-timeout", "60", "db", stdout=subprocess.DEVNULL)


def capture_case(compose, lab, db, web, fault, private, log):
    adapters = {
        "database stopped": lambda: database_stop(compose, db),
        "policy denial": lambda: database_denial(compose, lab),
        "query timeout": lambda: database_timeout(compose),
        "healthy": nullcontext,
    }
    capture = labtools.begin_capture(compose)
    capture_saved = False
    pcap = private / "denial.pcap"  # The shared exporter writes this filename.
    try:
        labtools.capture_ready(capture)
        start = time.time()
        with adapters[fault]():
            health = labtools.request(compose, "case", "health")
            items = labtools.request(compose, "case", "items")
            dump(private / "requests.json", [health, items])
            require((health["status"], health["body"]) == (200, {"status": "ok"}),
                    "The health response differed from the fixed fixture")
            expected = (200, labtools.ITEMS) if fault == "healthy" else (503, {"error": "database unavailable"})
            require((items["status"], items["body"]) == expected and 0 <= items["seconds"] <= 8,
                    "The /items response or deadline differed from the fixed fixture")
            dump(private / "window.json", {"log_started": start, "log_ended": items["ended"] + 1})
            labtools.save_capture(capture, private)
            capture_saved = True
            database_log, web_log = get_logs(db), get_logs(web)
            (private / "postgresql.log").write_text(database_log)
            (private / "web.log").write_text(web_log)
            card = {
                "http": {"health": health["status"], "items": items["status"]},
                "database": wire_facts(pcap, items),
                "logs": public_logs(database_log, web_log, start, items["ended"] + 1),
            }
        return card
    finally:
        try:
            if not capture_saved:
                try:
                    labtools.save_capture(capture, private)
                except (OSError, RuntimeError, subprocess.CalledProcessError, tarfile.TarError) as error:
                    labtools.record(f"Partial capture could not be retained: {error}", log)
            if pcap.exists():
                pcap.rename(private / "case.pcap")
        finally:
            labtools.execute(*DOCKER, "rm", "-f", capture, stdout=subprocess.DEVNULL)


def run_case(private, public, fault, expected):
    labtools.confirm_down()
    lab = labtools.stage_lab(KIT / "vn-lab", private)
    log = private / "run.log"
    compose = (*DOCKER, "compose", "-p", "steve-vn", "-f", str(lab / "docker-compose.yml"),
               "--env-file", "/dev/null")
    try:
        labtools.lab_command(lab, "start", log)
        db = labtools.output(*compose, "ps", "--quiet", "db")
        web = labtools.output(*compose, "ps", "--quiet", "web")
        card = capture_case(compose, lab, db, web, fault, private, log)
        labtools.lab_command(lab, "verify", log)
    finally:
        pcap = private / "case.pcap"
        previous_hash = digest(pcap) if pcap.exists() else None
        labtools.lab_command(lab, "stop", log)
        labtools.confirm_down()
        if previous_hash:
            require(digest(pcap) == previous_hash, "Capture changed during teardown")

    if expected == "insufficient evidence":
        card = {"http": card["http"], "database": None, "logs": []}
    public.mkdir()
    dump(public / "public.json", card)
