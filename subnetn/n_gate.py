"""Guest collector barriers and live observations for the isolated training lab.

The renderer stages this module in the trusted kit, setting SLOT and GATES.
check_positive is also usable with a trusted slot decoder during offline review.
"""
import hashlib
import json
import os
from ipaddress import IPv4Address
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time


SLOT = None
GATES = {}
ROOT = Path(__file__).resolve().parent.parent.parent
PROGRESS = Path("/tmp/diag-progress")
MAX_HOLD_NS = 2400 * 10**9
DOCKER = ("sudo", "-n", "docker", "--host", "unix:///var/run/docker.sock")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def _data_row(item):
    fields = str(item["id"]).encode(), item["label"].encode()
    block = struct.pack("!H", len(fields))
    for field in fields:
        block += struct.pack("!I", len(field)) + field
    return b"D" + struct.pack("!I", len(block) + 4) + block


def check_positive(packets, observation, decoder):
    """Bind the positive observation to both responses in its own request window."""
    require(observation["status"] == 200 and observation["path"] == "items"
            and observation["body"] == decoder.SEED_ITEMS, "Wrong positive gate observation")
    window = decoder.in_window(packets, observation)
    get, reply = decoder.http_response(window, "items", observation)
    flows = set(decoder.query_flows(window))
    require(len(flows) == 1, "Expected one established seeded SQL request")
    syn, synack, ack, sql = flows.pop()
    packet = {p.number: p for p in window}
    responses = [p for p in window if p.protocol == 6 and p.source == decoder.DB
                 and p.destination == packet[sql].source and sql < p.number < reply]
    expected = b"".join(_data_row(item) for item in decoder.SEED_ITEMS)
    rows = [decoder.at_position(spans, data.index(expected))
            for data, spans in decoder.tcp_contents(responses) if expected in data]
    require(len(rows) == 1 and decoder.ordered(window, get, syn, synack, ack, sql, rows[0], reply),
            "Expected both seeded PostgreSQL rows before HTTP 200")
    client = packet[get].source
    require(client[0] == str(IPv4Address(decoder.WEB[0]) + 20), "Unexpected HTTP observer endpoint")
    downstream = [p for p in window if p.protocol == 6 and p.source == decoder.WEB and p.destination == client]
    chunks = list(decoder.tcp_contents(downstream))
    require(len(chunks) == 1 and chunks[0][0].partition(b"\r\n\r\n")[2] == json.dumps(decoder.SEED_ITEMS).encode(),
            "Captured HTTP body differs from both seeded items")
    return {"get": get, "sql": sql, "rows": rows[0], "response": reply}


def _read(path):
    return json.loads(path.read_bytes())


def _publish(path, value):
    """Publish one complete message. A previous action can never be overwritten."""
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")
    try:
        os.link(temporary, path)
    finally:
        temporary.unlink()


def _boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _start(pid):
    require(type(pid) is int and pid > 0, "Invalid guest process")
    # After the final parenthesis, field 3 is state and 22 is starttime.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    require(fields[0] not in ("X", "Z", "T", "t"), "Guest process stopped")
    return int(fields[19])


def _remaining(held):
    remaining = held["held_since_ns"] + MAX_HOLD_NS - time.monotonic_ns()
    require(remaining > 0, "Guest gate exceeded its 40-minute deadline")
    return remaining / 10**9


def _docker(held, *args):
    return subprocess.check_output((*DOCKER, *args), timeout=min(10, _remaining(held)))


def _inspect(held):
    session = held["session"]
    require(re.fullmatch("[0-9a-f]{64}", session), "Invalid capture session")
    ids = _docker(held, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project=steve-vn").decode().split()
    require(len(set(ids)) == len(ids) and all(re.fullmatch("[0-9a-f]{64}", item) for item in ids),
            "Invalid guest IDs")
    # The capture image can inherit Compose labels. It is checked separately below.
    ids = [item for item in ids if item != session]
    require(len(ids) == 3, "Unexpected guest service set")
    capture, *containers = json.loads(_docker(held, "inspect", session, *ids))
    require([c["Id"] for c in containers] == ids, "Service identity differs")
    require(capture["Id"] == session and capture["State"]["Running"] and capture["Path"] == "tcpdump"
            and not capture["State"]["Paused"], "Capture is no longer listening")
    services = {}
    for item in containers:
        state, host, labels = item["State"], item["HostConfig"], item["Config"]["Labels"]
        require(state["Running"] and not state["Paused"] and state.get("Health", {}).get("Status", "healthy") == "healthy"
                and not host["PublishAllPorts"] and not host["PortBindings"] and not host["Privileged"]
                and not any((item["NetworkSettings"]["Ports"] or {}).values())
                and labels["com.docker.compose.project"] == "steve-vn", "Inactive or published service")
        pid = state["Pid"]
        services[labels["com.docker.compose.service"]] = [item["Id"], pid, _start(pid)]
    network = capture["HostConfig"]["NetworkMode"]
    require(set(services) == {"web", "db", "observer"}
            and re.fullmatch("container:[0-9a-f]{12,64}", network)
            and services["web"][0].startswith(network.split(":")[1]),
            "Capture is not bound to this lab's web service")
    return capture["State"]["Pid"], services


def _observe(directory, held, initial=False):
    from tools import verify_dns

    gate = held["gate"]
    number = int(gate)
    progress = [f"case-{index:02d}" for index in range(1, number + 1)]
    completed = directory.parents[1] / "reviewer-summaries"
    require(PROGRESS.read_text().splitlines() == progress
            and sorted(p.parent.name for p in completed.glob("*/public.json")) == progress[:-1],
            "Unexpected guest case progress")
    require(held["boot_id"] == _boot() and held["slot"] == SLOT
            and held["workload_start"] == _start(held["workload_pid"]), "Guest controller identity changed")
    pid, services = _inspect(held)
    start = _start(pid)
    service_record = ROOT / (".services-" + gate)
    if initial:
        _publish(service_record, services)
    else:
        require(services == _read(service_record) and held["capture_pid"] == pid and held["capture_start"] == start,
                "Guest capture or service restarted")

    # tcpdump uses -U. Read its live output without stopping the capture or
    # changing the collector's copy. The final archived capture must extend it.
    prefix = _docker(held, "exec", held["session"], "cat", "/tmp/denial.pcap")
    if not initial:
        require(len(prefix) >= held["capture_bytes"]
                and hashlib.sha256(prefix[:held["capture_bytes"]]).hexdigest() == held["capture_sha256"],
                "Capture did not retain the held prefix")
    observation = _read(directory / "barrier.json")
    # Retain the latest complete prefix in a partial return if the host
    # interrupts a hold before the collector can export the final capture.
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as sample:
        sample.write(prefix)
        sample.flush()
    partial = directory / "active.pcap"
    os.replace(sample.name, partial)
    check_positive(verify_dns.decode_pcap(partial), observation, verify_dns)
    require(start == _start(pid) and held["workload_start"] == _start(held["workload_pid"]),
            "Guest process changed during observation")
    _remaining(held)
    return dict(held, capture_pid=pid, capture_start=start, capture_bytes=len(prefix),
                capture_sha256=hashlib.sha256(prefix).hexdigest(), completed=number - 1,
                guest_ns=time.monotonic_ns(), status=observation["status"], body=observation["body"])


def _signal(gate):
    return ROOT / (".release-" + gate)


def active_case(compose, directory, capture, request, validate_response):
    """Run inside the collector after tcpdump starts, before a scored request."""
    gate = directory.name.removeprefix("case-")
    with PROGRESS.open("x" if gate == "01" else "a") as stream:
        stream.write(directory.name + "\n")
    if gate not in GATES:
        return
    require(directory == _directory(gate) and not _signal(gate).exists(), "Unexpected case or stale release")
    start = time.monotonic_ns()
    observation = request(compose, GATES[gate], "items")
    validate_response(observation)
    _publish(directory / "barrier.json", observation)
    identity = dict(slot=SLOT, gate=gate, boot_id=_boot(), session=capture, held_since_ns=start,
                    workload_pid=os.getpid(), workload_start=_start(os.getpid()))
    held = _observe(directory, identity, initial=True)
    _publish(directory / "held.json", held)
    while not _signal(gate).exists():
        require(held["capture_start"] == _start(held["capture_pid"]), "Capture ended during hold")
        time.sleep(min(0.25, _remaining(held)))
    action = _read(_signal(gate))
    require(action["session"] == capture, "Wrong capture release")
    # The collector itself acknowledges, so a host marker alone cannot prove resume.
    released = _observe(directory, held)
    released["action_id"] = action["action_id"]
    _publish(directory / "released.json", released)
    (directory / "active.pcap").unlink()


def _directory(gate):
    return ROOT / "output/diagnostic/private/raw/private" / ("case-" + gate)


def command(verb, gate, *arguments):
    require(gate in GATES and verb in ("sample", "release", "compose"), "Unknown guest operation")
    directory = _directory(gate)
    marker = directory / "held.json"
    if verb == "sample" and not marker.exists():
        return "null"
    held = _read(marker)
    require(held["gate"] == gate and not _signal(gate).exists(), "Case is not held")
    if verb == "release":
        action, = arguments
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", action), "Invalid release identifier")
        _remaining(held)
        _publish(_signal(gate), {"session": held["session"], "action_id": action})
        ack = directory / "released.json"
        while not ack.exists():
            require(_start(held["workload_pid"]) == held["workload_start"], "Collector ended before release")
            time.sleep(min(0.1, _remaining(held)))
        result = _read(ack)
        require(result["action_id"] == action and result["session"] == held["session"], "Wrong release acknowledgement")
    else:
        result = _observe(directory, held)
        require(not _signal(gate).exists(), "Release during observation")
        if verb == "compose":
            return str(directory / "vn-lab/docker-compose.yml")
    return json.dumps(result, sort_keys=True)


def main():
    print(command(*sys.argv[1:]))
