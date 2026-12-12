"""Build synthetic offline case histories. These tests never start a guest."""
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import IPv4Address
import json
from pathlib import Path
import shutil
import struct
import sys
import tarfile
import tempfile
from uuid import UUID

sys.path.insert(0, sys.argv[1])
sys.argv[0] = sys.argv[1]
from baseline_review import CASES, digest
from live_overlap import ITEMS
import n_gate
import n_plan
import n_review as review

EXAMPLES = Path(__file__).resolve().parent / "examples"
DNS = review.DNS
POLICY = "policy denial"
TIMEOUT = "query timeout"
STOP = "database stopped"
OK = "healthy"


def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(review._encode(obj) + b"\n")


@contextmanager
def refused(label):
    try:
        yield
    except ValueError as error:
        print("Refused", label, "-", error)
    else:
        raise AssertionError(f"Accepted {label}")


class Trace:
    """Write a short Linux SLL2 trace in memory, using no network sockets."""
    def __init__(self, run, reviewer):
        self.wire = run.verify_dns
        self.http = (reviewer.TARGET_OBSERVER, 12345)
        self.db = (self.wire.DB_CLIENT, 23456)
        self.raw = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 276)

    def add(self, src, dst, data=b"", flags=16, seq=1, ack=1, udp=False):
        ports = struct.pack("!HH", src[1], dst[1])
        if udp:
            segment = ports + struct.pack("!HH", 8+len(data), 0)
        else:
            segment = ports + struct.pack("!IIBBHHH", seq, ack, 80, flags, 512, 0, 0)
        payload = segment + data
        ip = struct.pack("!BBHHHBBH", 69, 0, 20+len(payload), 0, 0, 64, 17 if udp else 6, 0)
        frame = b"\x08\x00" + bytes(18) + ip + IPv4Address(src[0]).packed + IPv4Address(dst[0]).packed + payload
        self.raw += struct.pack("<IIII", self.second, self.usec, len(frame), len(frame)) + frame
        self.usec += 1000

    def dns(self, fault):
        client = ("127.0.0.1", 45678)
        question = b"\x08database\x0asubnetzero\x04test\0\0\1\0\1"
        self.add(client, self.wire.DNS, struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + question, udp=True)
        answer = b"" if fault else b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + IPv4Address(self.wire.DB[0]).packed
        message = struct.pack("!6H", 1, 0x8183 if fault else 0x8180, 1, int(not fault), 0, 0)
        self.add(self.wire.DNS, client, message + question + answer, udp=True)

    def sql(self, label):
        client, server = self.db, self.wire.DB
        self.add(client, server, flags=2, seq=0, ack=0)
        self.add(server, client, flags=18, seq=0)
        self.add(client, server)
        if label != POLICY:
            self.add(client, server, self.wire.QUERY_MESSAGE)
        if label == OK:
            rows = b"".join(n_gate._data_row(item) for item in ITEMS)
            self.add(server, client, rows)
            return
        code = "28000" if label == POLICY else "57014"
        message = (f'pg_hba.conf rejects connection for host "{client[0]}"' if label == POLICY
                   else "canceling statement due to statement timeout")
        fields = f"C{code}\0M{message}\0\0".encode()
        self.add(server, client, b"E" + struct.pack("!I", 4+len(fields)) + fields)
        self.reason = message

    def request(self, second, endpoint, label=OK, named=False, phase="case"):
        self.second, self.usec = second, 1000
        self.add(self.http, self.wire.WEB, f"GET /{endpoint} HTTP/1.1\r\n\r\n".encode())
        if endpoint == "items":
            if named:
                self.dns(label == DNS)
            if label not in (DNS, STOP):
                self.sql(label)
            body = ITEMS if label == OK else {"error": "database unavailable"}
        else:
            body = {"status": "ok"}
        status = 200 if label == OK else 503
        response = f"HTTP/1.0 {status} status\r\n\r\n".encode() + json.dumps(body).encode()
        self.add(self.wire.WEB, self.http, response)
        return dict(started=second, ended=second+.5, seconds=.5, status=status, body=body, path=endpoint, phase=phase)


def stamp(second):
    return datetime.fromtimestamp(second, timezone.utc).isoformat().replace("+00:00", "Z")


def sample(trace, private, second, slot, boot, gate, phase):
    write(private / "barrier.json", trace.request(second, "items", phase=phase))
    held = dict(slot=slot, boot_id=boot, gate=gate, completed=int(gate)-1, status=200, body=ITEMS,
                session=sha256((slot+gate).encode()).hexdigest(), workload_pid=10, workload_start=20,
                capture_pid=30, capture_start=40, held_since_ns=50, guest_ns=60, capture_bytes=len(trace.raw),
                capture_sha256=sha256(trace.raw).hexdigest())
    ack = dict(held, guest_ns=90, action_id="h00"+slot+gate)
    write(private / "held.json", held)
    write(private / "released.json", ack)
    return dict(samples=[dict(held, guest_ns=70), dict(held, guest_ns=80)], ack=ack)


def case_files(trace, private, label, start, run, dns_case):
    (private / "run.log").write_text("".join(f"vn.sh {a} exited 0\n" for a in ("start", "verify", "stop")))
    shutil.copytree(run.KIT / "vn-lab", private / "vn-lab")
    if label == DNS:
        compose = private / "vn-lab/docker-compose.yml"
        compose.write_text(compose.read_text().replace(
            '    command: ["python3", "-u", "/opt/vn/app.py"]\n',
            '    command: ["python3", "-B", "-u", "/opt/vn/dns_app.py"]\n'
            '    volumes:\n'
            '      - ./dns-overlay/dns_app.py:/opt/vn/dns_app.py:ro\n'
            '      - ./dns-overlay/state:/opt/vn/dns-state:ro\n'))
        overlay = private / "vn-lab/dns-overlay"
        (overlay / "state").mkdir(parents=True)
        (overlay / "state/mode").write_text("present")
        shutil.copyfile(run.KIT / "tools/dns_app.py", overlay / "dns_app.py")
        write(private / "environment.json", {})
        observed = {}
        for phase, offset in (("baseline", 0), ("fault", 2), ("recovery", 5)):
            observed[phase] = dict(health=trace.request(start+offset, "health", phase=phase),
                                   items=trace.request(start+offset+1, "items", DNS if phase == "fault" else OK,
                                                       named=True, phase=phase))
            if phase == "fault":
                trace.second, trace.usec = start+4, 1000
                trace.sql(OK)
        write(private / "requests.json", observed)
        probe = dict(started=start+4, ended=start+4.5, items=ITEMS, destination=trace.wire.DB[0])
        write(private / "postgres-control.json", dict(before="up", after="up", direct_ip=probe))
        (private / "dns.pcap").write_bytes(trace.raw)
        (private / "services.log").write_text(stamp(start+3) + " DNS NXDOMAIN for database.subnetzero.test\n")
        return dns_case.reconstruct(private)

    health = trace.request(start, "health")
    items = trace.request(start+1, "items", label)
    write(private / "requests.json", [health, items])
    write(private / "window.json", dict(log_started=start-1, log_ended=start+2))
    (private / "case.pcap").write_bytes(trace.raw)
    log = ""
    if label == STOP:
        log = stamp(start-.5) + " database system is shut down\n"
    if label in (POLICY, TIMEOUT):
        log = stamp(start+1) + " " + trace.reason + "\n"
    (private / "postgresql.log").write_text(log)
    (private / "web.log").write_text("")
    raw, name = private.parents[1], private.name
    public = raw / "public" / name / "public.json"
    write(public, dict(database={}, logs=[]))
    card = run.pack.legacy_reconstruct.reconstruct_case(raw, name)
    write(public, card)
    return card


def seal(root, name, paths):
    target = root / name
    target.write_text("".join(f"{digest(p)}  {p.relative_to(root)}\n" for p in sorted(paths)
                              if p.is_file() and p != target))
    return digest(target)


def make(job, config, mode, host):
    slot = config["slot"]
    folder = job / config["evidence_path"]
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("multipass.log", "diagnostic.log"):
        (folder / name).touch()
    boot = host["boots"][slot] = str(UUID(int=int(slot), version=4))
    gates = host["gates"][slot] = {}
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t).resolve()
        output = tmp / "output"
        data = output / "diagnostic"
        raw = data / "private/raw"
        raw.mkdir(parents=True)
        write(output / "identity.json", config)
        for name, text in {"teardown.log": "PASS: guest lab containers, networks and bridges removed",
                           "result.txt": "GUEST DIAGNOSTIC PASS", "guest-exit-code": "0",
                           "diag-progress": "\n".join(sorted(CASES)), "guest-platform.txt": "fixture",
                           "provision.log": "", "diagnostic.log": "", "diagnostic/prepare.log": "",
                           "diagnostic/private/collection.log": ""}.items():
            (output / name).write_text(text+"\n")
        phases = review._phases(mode, slot)
        labels = {}
        with review.trusted(tmp / "trusted", config, mode) as (run, dns_case, reviewer):
            kinds = [DNS, POLICY, STOP, TIMEOUT, OK, POLICY, TIMEOUT, DNS, STOP, POLICY, DNS, TIMEOUT]
            for i, (case, label) in enumerate(zip(sorted(CASES), kinds)):
                spec = labels[case] = dict(fixture=label, source=case, expected=label)
                if i >= 9:
                    spec.update(control=list(review.CONTROLS)[i-9], expected="insufficient evidence")
                private = raw / "private" / case
                private.mkdir(parents=True)
                trace = Trace(run, reviewer)
                start = 1_700_000_000+1000*int(slot)+100*i
                gate = case[-2:]
                if gate in phases:
                    gates[gate] = sample(trace, private, start-10, slot, boot, gate, phases[gate])
                summary = case_files(trace, private, label, start, run, dns_case)
                write(raw / "reviewer-summaries" / case / "public.json", summary)
            collection = dict(completed_cases=sorted(CASES), teardown="verified")
            write(raw / "collection-receipt.json", collection)
            write(data / "provenance.json", dict(collection, host=config["vm_name"],
                                                  kit_sha256=digest(run.KIT / "KIT-SHA256SUMS")))
            key = data / "private/answer-key.json"
            write(key, labels)
            (key.parent / "ANSWER-KEY-SHA256").write_text(f"{digest(key)}  answer-key.json\n")
            shared = run.build_shared(raw, data, labels)
            manifest = seal(data, "REVIEW-SHA256SUMS", shared.rglob("*"))
            verdicts = reviewer.review_directory(shared)
            write(data / "verdicts.json", verdicts)
            write(data / "verdict-binding.json", dict(review_manifest_sha256=manifest,
                  verdicts_sha256=digest(data / "verdicts.json"), committed_plan_sha256=digest(key),
                  reference_key_sha256=digest(data / "private/reference-key.json")))
            decisions = {name: {"pass": True, **row} for name, row in verdicts.items()}
            write(data / "result.json", dict(score=12, cases=12, decisions=decisions))
        seal(tmp, "output/SHA256SUMS", output.rglob("*"))
        with tarfile.open(folder / "evidence.tar.gz", "w:gz", format=tarfile.GNU_FORMAT) as stream:
            stream.add(output, arcname="output")


def run(mode, n):
    request = review.read(EXAMPLES / ("graduation.json" if mode == "graduation" else f"simultaneous-{n}.json"))
    inventory = review.read(EXAMPLES / "inventory.json")
    if n == 2:
        request["pool"] = "172.29.224.0/19"
        inventory["routes"][1]["dst"] = "172.29.224.0/22"
        inventory["interfaces"][0]["addresses"] += ["172.29.228.1/23", "172.29.230.1/24"]
    plan = n_plan.offline(request, inventory, digest(Path(sys.argv[0])))
    n_plan.validate(plan)
    if n == 2:
        assert plan["slots"][0]["dmz_cidr"] == "172.29.231.0/24"
        assert plan["slots"][0]["backend_cidr"] == "172.29.232.0/24"
    host = dict(job_id=plan["job_id"], plan_sha256=plan["plan_sha256"], boots={}, exports={}, gates={})
    with tempfile.TemporaryDirectory() as t:
        job = Path(t).resolve()
        for config in plan["slots"]:
            slot = config["slot"]
            make(job, config, mode, host)
            host["exports"][slot] = review.export(job, plan, slot, host["boots"][slot])
        write(job / "host.json", host)
        if mode == "graduation":
            review.prepare(job, plan)
        result = review.check(job, plan)
        assert len(result["controls"]["swaps"]) == n*(n-1)
        assert len(result["controls"]["citations"]) == n
        for slot, data in result["slots"].items():
            assert data["score"] == data["cases"] == 12
            assert result["controls"]["citations"][slot]["failed"] == ["case-01"]
        if mode == "graduation":
            for slot, data in result["slots"].items():
                assert review.check(job, plan, slot)["slots"] == {slot: data}
            negatives(job, plan, host)
        print("PASS synthetic", mode, n, 12*n, "cases,", n*(n-1), "ordered swaps,", n, "citations")


def negatives(job, plan, host):
    first = job / "slots/01"
    archive = first / "evidence.tar.gz"
    original = archive.read_bytes()
    proof = digest(archive)

    def reject(label):
        with refused(label):
            review.check(job, plan, "01")

    for name in ("manifest.json", "blinded-verdicts.json", "sealed-references.json"):
        member = first / name
        saved = member.read_bytes()
        member.write_bytes(b"{}\n")
        reject("changed " + name)
        member.write_bytes(saved)
    (first / "extra").touch()
    reject("unlisted file")
    (first / "extra").unlink()
    archive.write_bytes((job / "slots/02/evidence.tar.gz").read_bytes())
    reject("different slot archive")
    archive.write_bytes(original)
    gate = host["gates"]["01"]["01"]
    for key, value in [("capture_sha256", "1"*64), ("capture_bytes", 26), ("workload_start", 1)]:
        saved = gate["samples"][0][key]
        gate["samples"][0][key] = value
        write(job / "host.json", host)
        reject("changed " + key)
        gate["samples"][0][key] = saved
    gate["ack"]["action_id"] += "-changed"
    write(job / "host.json", host)
    reject("changed release")
    gate["ack"]["action_id"] = gate["ack"]["action_id"].removesuffix("-changed")
    write(job / "host.json", host)

    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        # A controller must also reject manipulated raw data on first
        # export, before any derived host manifest can protect the files.
        output = review.unpack(archive, tmp / "inner")
        data = output / "diagnostic"
        raw = data / "private/raw/private"
        mutations = [
            ("missing guest cleanup", output / "teardown.log", b""),
            ("log removed", raw / "case-02/postgresql.log", b""),
            ("staged script changed", raw / "case-03/vn-lab/isolation.py", b"raise AssertionError()"),
            ("raw query changed", raw / "case-01/dns.pcap", (raw / "case-01/dns.pcap").read_bytes()
             .replace(b"SELECT", b"SELEcT", 1)),
            ("shared capture changed", data / "shared-cases/case-01/shared.pcap", b"bad"),
            ("wrong slot", output / "identity.json", review._encode(plan["slots"][1])),
        ]
        for label, member, replacement in mutations:
            saved = member.read_bytes()
            member.write_bytes(replacement)
            seal(tmp / "inner", "output/SHA256SUMS", output.rglob("*"))
            with tarfile.open(archive, "w:gz", format=tarfile.GNU_FORMAT) as stream:
                stream.add(output, arcname="output")
            with refused(label):
                review.export(job, plan, "01", host["boots"]["01"])
            member.write_bytes(saved)
        archive.write_bytes(original)
        bad = tmp / "bad.tar.gz"
        for i, blob in enumerate([original[:-1], original+original]):
            bad.write_bytes(blob)
            with refused(("truncated gzip", "second gzip member")[i]):
                review.unpack(bad, tmp / f"bad{i}")
        for i, (name, kind) in enumerate([("output/../x", tarfile.REGTYPE), ("/output/x", tarfile.REGTYPE),
                                          ("output//x", tarfile.REGTYPE), ("output/a", tarfile.SYMTYPE),
                                          ("output/a", tarfile.LNKTYPE), ("output", tarfile.DIRTYPE)]):
            with tarfile.open(bad, "w:gz", format=tarfile.GNU_FORMAT) as stream:
                directory = tarfile.TarInfo("output")
                directory.type = tarfile.DIRTYPE
                stream.addfile(directory)
                item = tarfile.TarInfo(name)
                item.type = kind
                stream.addfile(item)
            with refused(f"unsafe {kind!r} {name}"):
                review.unpack(bad, tmp / f"unsafe{i}")
    assert digest(archive) == proof
    with refused("duplicate property"):
        review._decode(b'{"slot":1,"slot":2}')
    with refused("non-finite timestamp"):
        review._decode(b'{"started":1e1000}')
    assert review.check(job, plan, "01")["slots"]["01"]["score"] == 12


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run the tests with assertions enabled")
    run("graduation", 3)
    for size in range(2, 9):
        run("simultaneous", size)
