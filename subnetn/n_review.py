"""Offline slot and cohort replay. Only the pinned executable supplies code."""
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import types
import uuid
from zipfile import ZipFile
import zlib

from baseline_review import CASES, check_diagnosis, digest, require
from diag_review import grade, manifest
from live_overlap import ITEMS, addresses
from paired_preflight import pairs_to_object
import n_guest
import n_plan

DNS = "name-resolution failure"
CONTROLS = {"remove": "policy denial", "late": DNS, "conflict": "query timeout"}
MIB = 1024 ** 2
EMPTY = bytes(512)


def _encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _decode(raw):
    # Legacy request windows and log records contain fractional timestamps.
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs_to_object)
    _encode(obj)  # Also rejects NaN/Infinity, overflow and invalid Unicode.
    return obj


def read(path):
    require(path.is_file() and not path.is_symlink(), f"Missing or unsafe {path.name}")
    return _decode(path.read_bytes())


def _inflate(archive, raw):
    """Accept one complete gzip member, with a hard bound on expanded bytes."""
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= 64*MIB,
            "Unsafe or oversize guest archive")
    stream = zlib.decompressobj(31)
    with archive.open("rb") as source:
        while block := source.read(65536):
            require(not stream.eof, "Trailing gzip stream")
            while block:
                raw.write(stream.decompress(block, MIB))
                require(not stream.unused_data and raw.tell() <= 128*MIB,
                        "Trailing or excessive guest data")
                block = stream.unconsumed_tail
    require(stream.eof and raw.tell() % 512 == 0, "Truncated guest stream")
    raw.seek(0)


def unpack(archive, root):
    """Read the guest's short-name GNU tar format, without extended records."""
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not root.is_symlink() and not any(root.iterdir()), "Expected an empty review directory")
        with tempfile.TemporaryFile() as raw:
            _inflate(archive, raw)
            seen, dirs = set(), set()
            while (block := raw.read(512)) != EMPTY:
                require(len(block) == 512 and len(seen) < 1024, "Missing tar EOF or excessive members")
                item = tarfile.TarInfo.frombuf(block, "ascii", "strict")
                name = block[:100].rstrip(b"\0").decode("ascii")
                if item.isdir():
                    name = name.removesuffix("/")
                path = Path(name)
                require(item.type in (tarfile.REGTYPE, tarfile.DIRTYPE) and not item.linkname
                        and name == item.name == path.as_posix() and path.parts[:1] == ("output",)
                        and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", x) for x in path.parts)
                        and path not in seen and (path.parent == Path(".") or path.parent in dirs)
                        and 0 <= item.size <= 16*MIB, "Unsafe guest member, size or order")
                seen.add(path)
                if item.isdir():
                    require(item.size == 0, "Nonempty directory entry")
                    dirs.add(path)
                    (root/path).mkdir(mode=0o700)
                    continue
                body = raw.read(item.size)
                require(len(body) == item.size and raw.read(-item.size % 512) == bytes(-item.size % 512),
                        "Truncated or malformed guest member")
                with (root/path).open("xb") as target:
                    target.write(body)
            require(raw.read(512) == EMPTY and not any(raw.read(10240)) and not raw.read(1),
                    "Truncated or extended guest tar")
            require(dirs == {p.parent for p in seen if len(p.parts) > 1}, "Unexpected empty directory")
        return root / "output"
    except (OSError, EOFError, tarfile.TarError, zlib.error) as error:
        raise ValueError(f"Invalid guest archive: {error}") from error


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextmanager
def trusted(tree, config, mode):
    """Isolate legacy absolute module names across successive slot renders."""
    with ZipFile(Path(sys.argv[0]).resolve()) as package:
        for item in package.namelist():
            if item.startswith("lab/"):
                path = tree / item[4:]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(package.read(item))
    n_guest.render(tree, config, mode)
    kit = tree / "diagnostic-kit"
    names = {"collect_db", "denial_tools", "packet_tools", "tools", "verify_dns",
             "_n_run", "_n_dns_case", "_n_reviewer"}
    def ours(key):
        return key in names or key.startswith(("tools.", "_subnetzero_shared_reviewer_"))
    previous = {k: sys.modules.pop(k) for k in list(sys.modules) if ours(k)}
    bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        tools = sys.modules["tools"] = types.ModuleType("tools")
        tools.__path__ = [str(kit / "tools")]
        _module("collect_db", kit / "collect_db.py")
        run = _module("_n_run", kit / "run.py")
        sys.modules["verify_dns"] = run.verify_dns
        dns_case = _module("_n_dns_case", kit / "tools/dns_case.py")
        reviewer = _module("_n_reviewer", kit / "tools/reviewer.py")
        yield run, dns_case, reviewer
    finally:
        sys.dont_write_bytecode = bytecode
        for name in list(sys.modules):
            if ours(name):
                del sys.modules[name]
        sys.modules.update(previous)


def _phases(mode, slot):
    gates = {"01": "ready"}
    if slot == "01":
        gates["12"] = "last"
    elif mode != "graduation" or slot != "03":
        gates["06"] = "mid"
    return gates


def _labels(data):
    private = data / "private"
    key = private / "answer-key.json"
    require((private / "ANSWER-KEY-SHA256").read_text() == f"{digest(key)}  answer-key.json\n",
            "Answer commitment changed")
    labels = read(key)
    require(list(labels) == sorted(CASES), "Wrong raw case set or order")
    controls = []
    for case, spec in labels.items():
        require(spec["source"] == case, "Wrong source case")
        if "control" in spec:
            controls.append(spec["control"])
            require(CONTROLS[spec["control"]] == spec["fixture"]
                    and spec["expected"] == "insufficient evidence", "Invalid controlled case")
        else:
            require(spec["fixture"] == spec["expected"], "Invalid direct case")
    require(sorted(controls) == sorted(CONTROLS), "Missing controlled case")
    return labels


def _inventory(output, labels, phases):
    names = {"SHA256SUMS", "diag-progress", "identity.json", "guest-platform.txt",
             "guest-exit-code", "result.txt", "teardown.log", "provision.log", "diagnostic.log"}
    files = {"REVIEW-SHA256SUMS", "provenance.json", "verdicts.json", "result.json",
             "verdict-binding.json", "prepare.log", "private/collection.log", "private/answer-key.json",
             "private/ANSWER-KEY-SHA256", "private/reference-key.json", "private/raw/collection-receipt.json"}
    for case, spec in labels.items():
        files.update(f"shared-cases/{case}/{x}" for x in ("shared.pcap", "logs.json", "observations.json"))
        files.update(f"private/fixtures/{case}/{x}" for x in ("capture.pcap", "service.log", "observations.json"))
        files.add(f"private/raw/reviewer-summaries/{case}/public.json")
        raw = {"requests.json", "run.log", "vn-lab/vn.sh", "vn-lab/isolation.py", "vn-lab/src/app.py",
               "vn-lab/src/Dockerfile", "vn-lab/README.md", "vn-lab/SHA256SUMS", "vn-lab/db/seed.sql",
               "vn-lab/db/pg_hba.conf", "vn-lab/docker-compose.yml"}
        if case[-2:] in phases:
            raw.update(("barrier.json", "held.json", "released.json"))
        if spec["fixture"] == DNS:
            raw.update(("dns.pcap", "services.log", "postgres-control.json", "environment.json",
                        "vn-lab/dns-overlay/dns_app.py", "vn-lab/dns-overlay/state/mode"))
        else:
            files.add(f"private/raw/public/{case}/public.json")
            raw.update(("case.pcap", "window.json", "web.log", "postgresql.log"))
        files.update(f"private/raw/private/{case}/{x}" for x in raw)
    names.update(f"diagnostic/{x}" for x in files)
    found = {str(p.relative_to(output)) for p in output.rglob("*") if p.is_file()}
    require(found == names, f"Guest file set changed: {sorted(found ^ names)[:3]}")
    for path in output.rglob("*.json"):
        read(path)


def _bind(output, config, boot_id):
    require(_encode(read(output / "identity.json")) == _encode(config)
            and read(output / "diagnostic/private/raw/private/case-01/held.json")["boot_id"] == boot_id,
            "Wrong evidence owner")


def _originals(data, labels, run, dns_case, work):
    """Recreate raw summaries, fixtures, controls, assembly and reference key."""
    raw = data / "private/raw"
    for case, label in labels.items():
        private = raw / "private" / case
        dns = label["fixture"] == DNS
        # These archived scripts are always inert data. Verify the staged
        # copies against the trusted inputs, including the DNS overlay.
        for name in run.labtools.SOURCES:
            staged = private / "vn-lab" / name
            expected = (run.KIT / "vn-lab" / name).read_bytes()
            if dns and name == "docker-compose.yml":
                expected = expected.replace(
                    b'    command: ["python3", "-u", "/opt/vn/app.py"]\n',
                    b'    command: ["python3", "-B", "-u", "/opt/vn/dns_app.py"]\n'
                    b'    volumes:\n'
                    b'      - ./dns-overlay/dns_app.py:/opt/vn/dns_app.py:ro\n'
                    b'      - ./dns-overlay/state:/opt/vn/dns-state:ro\n')
            require(staged.read_bytes() == expected, f"{case}: changed staged lab input {name}")
        if dns:
            overlay = private / "vn-lab/dns-overlay"
            require(digest(overlay / "dns_app.py") == digest(run.KIT / "tools/dns_app.py")
                    and (overlay / "state/mode").read_bytes() == b"present",
                    f"{case}: changed DNS overlay")
        log = (private / "run.log").read_text()
        require(re.findall(r"vn\.sh (start|verify|stop) exited 0\b", log) == ["start", "verify", "stop"],
                f"{case}: missing service lifecycle")
        if label["fixture"] == DNS:
            rebuilt = dns_case.reconstruct(private)
        else:
            rebuilt = run.pack.legacy_reconstruct.reconstruct_case(raw, case)
            require(rebuilt["database"] is not None, f"{case}: redacted raw case")
        require(_encode(rebuilt) == _encode(read(raw / "reviewer-summaries" / case / "public.json")),
                f"{case}: raw summary changed")
    (work / "private").mkdir(parents=True)
    run.build_shared(raw, work, labels)
    for path in work.rglob("*"):
        if path.is_file():
            rel = path.relative_to(work)
            require(digest(path) == digest(data / rel), f"Raw reconstruction differs: {rel}")


def _gate(raw, gate, phase, config, boot, decoder, host):
    from n_gate import check_positive
    directory = raw / "private" / ("case-" + gate)
    observation = read(directory / "barrier.json")
    requests = read(directory / "requests.json")
    dns = isinstance(requests, dict)
    health = requests["baseline"]["health"] if dns else requests[0]
    require(observation["phase"] == phase and observation["path"] == "items"
            and observation["status"] == 200 and _encode(observation["body"]) == _encode(ITEMS)
            and all(type(observation[k]) in (int, float) and math.isfinite(observation[k])
                    for k in ("started", "ended", "seconds"))
            and 0 <= observation["seconds"] <= 8
            and observation["started"] < observation["ended"] <= health["started"],
            f"{gate}: bad positive observation")
    capture = directory / ("dns.pcap" if dns else "case.pcap")
    held = read(directory / "held.json")
    ack = read(directory / "released.json")
    require(held["slot"] == config["slot"] and held["gate"] == gate and held["boot_id"] == boot
            and type(held["completed"]) is int and held["completed"] == int(gate) - 1
            and re.fullmatch(r"[a-f0-9]{64}", held["session"])
            and all(type(held[k]) is int and held[k] > 0 for k in
                    ("capture_pid", "capture_start", "workload_pid", "workload_start", "held_since_ns"))
            and held["status"] == 200 and _encode(held["body"]) == _encode(ITEMS)
            and isinstance(ack["action_id"], str) and ack["action_id"], f"{gate}: invalid gate identity")
    samples = []
    if host is not None:
        samples = host["samples"]
        require(samples and _encode(host["ack"]) == _encode(ack), f"{gate}: host release differs")
    original = capture.read_bytes()
    when, count = held["held_since_ns"], 25
    lengths = set()
    for snapshot in [held, *samples, ack]:
        size, now = snapshot["capture_bytes"], snapshot["guest_ns"]
        expected = dict(held, capture_bytes=size, guest_ns=now, capture_sha256=sha256(original[:size]).hexdigest())
        if snapshot is ack:
            expected.update(action_id=ack["action_id"])
        require(_encode(snapshot) == _encode(expected)
                and type(now) is int and when < now < held["held_since_ns"] + 2400*10**9
                and type(size) is int and count <= size < len(original), f"{gate}: gate continuity changed")
        when, count = now, size
        lengths.add(size)

    # Every observed prefix, including the initial hold, must already
    # establish the positive path. The scored request must follow release.
    packets = decoder.decode_pcap(capture)
    proof = check_positive(packets, observation, decoder)
    observer, = addresses(config, "dmz_cidr", 30)
    require(any(p.number == proof["get"] and p.source[0] == observer for p in packets),
            f"{gate}: positive path did not start at the slot observer")
    with tempfile.TemporaryDirectory() as directory:
        prefix = Path(directory) / "prefix.pcap"
        for size in sorted(lengths):
            prefix.write_bytes(original[:size])
            before = decoder.decode_pcap(prefix)
            require(check_positive(before, observation, decoder) == proof, "Changed positive path")
    get, reply = decoder.http_response(packets, "health", health)
    require(health["status"] == 200 and before[-1].number < get < reply,
            f"{gate}: missing subsequent activity in the held capture")
    return dict(session=held["session"], action_id=ack["action_id"], packets=proof,
                resumed_get=get, resumed_reply=reply, capture_sha256=digest(capture),
                held_bytes=held["capture_bytes"], released_bytes=count, final_bytes=len(original))


def _citation(data, config, reviewer):
    # Separate copy decoded afresh. The shared capture and sealed submission
    # remain read-only, including on failure.
    verdicts = read(data / "verdicts.json")
    answers = read(data / "private/answer-key.json")
    policies = read(data / "private/reference-key.json")
    def failures():
        return sorted(c for c in CASES if not grade(verdicts[c], answers[c], policies[c]))
    require(not failures(), "Invalid positive control")
    neighbours = set(n_guest.neighbours(config).values())
    packets = reviewer.tool("verify_dns").decode_pcap(data / "shared-cases/case-01/shared.pcap")
    for packet in packets:
        citation = f"packet:{packet.number}"
        if (packet.source[0] in neighbours and not reviewer.target_packet(packet)
                and citation not in policies["case-01"]["allowed_references"]):
            verdicts["case-01"]["references"].append(citation)
            failed = failures()
            require(failed == ["case-01"], "Neighbour citation did not fail only case 01")
            return dict(citation=citation, source=packet.source[0], score=len(CASES)-len(failed),
                        failed=failed, changed_case=verdicts["case-01"])
    raise ValueError("No ineligible neighbouring packet")


def _receipt(path, value, write):
    body = _encode(value) + b"\n"
    require(not path.is_symlink(), "Linked slot receipt")
    if write and not path.exists():
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(stream.name, path)
    require(path.is_file() and path.read_bytes() == body, f"Changed or missing slot receipt {path.name}")
    return digest(path)


def _replay(job, plan, config, boot, host=None, write=False, peers=()):
    slot = config["slot"]
    mode = plan["request"]["mode"]
    phases = _phases(mode, slot)
    require(str(uuid.UUID(boot)) == boot, "Invalid guest boot")
    folder = job / "slots" / slot
    archive = folder / "evidence.tar.gz"
    require(folder.resolve() == folder.absolute() and not archive.is_symlink(), "Unsafe slot path")
    if not write:
        require({p.name for p in folder.iterdir()} ==
                {"evidence.tar.gz", "multipass.log", "diagnostic.log", "manifest.json",
                 "blinded-verdicts.json", "sealed-references.json"}, "Wrong slot file set")
    original = digest(archive)
    if host is not None:
        require(host["exports"][slot]["archive_sha256"] == original and set(host["gates"][slot]) == set(phases),
                f"{slot}: export or gate mismatch")
    swaps = []
    with tempfile.TemporaryDirectory(prefix="subnetn-review-") as name:
        tmp = Path(name).resolve()
        root = tmp / "evidence"
        output = unpack(archive, root)
        manifest(root, output / "SHA256SUMS", output)
        _bind(output, config, boot)
        for peer in peers:
            if peer["slot"] != slot:
                try:
                    _bind(output, peer, host["boots"][peer["slot"]])
                except ValueError as error:
                    require(str(error) == "Wrong evidence owner", "Unexpected swap refusal")
                    swaps.append(dict(source=slot, rejected_as=peer["slot"], archive_sha256=original))
                else:
                    raise ValueError("Whole-bundle substitution accepted")
        require((output / "guest-exit-code").read_text().strip() == "0"
                and (output / "result.txt").read_text().strip() == "GUEST DIAGNOSTIC PASS"
                and (output / "diag-progress").read_text().splitlines() == sorted(CASES)
                and "PASS: guest lab containers, networks and bridges removed" in
                (output / "teardown.log").read_text().splitlines(), f"{slot}: guest incomplete")
        data = output / "diagnostic"
        labels = _labels(data)
        _inventory(output, labels, phases)
        manifest(data, data / "REVIEW-SHA256SUMS", data / "shared-cases")
        proof = digest(data / "REVIEW-SHA256SUMS")
        submission = read(data / "verdicts.json")
        sealed = dict(answers=labels, references=read(data / "private/reference-key.json"),
                      binding=read(data / "verdict-binding.json"))
        # Verify all detached bindings before executing any reconstruction.
        receipt = dict(schema_version=1, source_commit=plan["source_commit"], package_sha256=plan["package_sha256"],
                       plan_sha256=plan["plan_sha256"], job_id=plan["job_id"], slot=slot, boot_id=boot,
                       lab_id=config["lab_id"], run_id=config["run_id"], vm_name=config["vm_name"],
                       archive_sha256=original, proof_sha256=proof, manifest_sha256=digest(output / "SHA256SUMS"),
                       blinded_sha256=sha256(_encode(submission) + b"\n").hexdigest(),
                       sealed_sha256=sha256(_encode(sealed) + b"\n").hexdigest())
        def receipts():
            _receipt(folder / "blinded-verdicts.json", submission, write)
            _receipt(folder / "sealed-references.json", sealed, write)
            _receipt(folder / "manifest.json", receipt, write)
        if not write:
            receipts()
        with trusted(tmp / "trusted", config, mode) as (run, dns_case, reviewer):
            provenance = read(data / "provenance.json")
            raw = data / "private/raw"
            collection = read(raw / "collection-receipt.json")
            require(provenance["host"] == config["vm_name"]
                    and provenance["kit_sha256"] == digest(run.KIT / "KIT-SHA256SUMS")
                    and all(provenance[k] == v for k, v in collection.items()), "Guest provenance mismatch")
            _originals(data, labels, run, dns_case, tmp / "rebuilt")
            gates = {gate: _gate(raw, gate, phase, config, boot, run.verify_dns,
                                 host["gates"][slot][gate] if host is not None else None)
                     for gate, phase in phases.items()}
            result = check_diagnosis(data, {"proof_sha256": proof}, reviewer, False)
            control = _citation(data, config, reviewer)
        manifest(root, output / "SHA256SUMS", output)
        require(digest(archive) == original, "Archive changed during replay")
        if write:
            receipts()
        export_record = dict(archive_sha256=original, score=result["score"], cases=result["total"], boot_id=boot)
        if host is not None:
            require(_encode(host["exports"][slot]) == _encode(export_record), "Host export differs")
        return export_record, dict(export_record, proof_sha256=proof, gates=gates, verdicts=submission), swaps, control


def _slots(plan):
    n_plan.validate(plan)
    slots = plan["slots"]
    n = plan["request"]["n"]
    require(2 <= n <= 8 and [c["slot"] for c in slots] == [f"{i:02}" for i in range(1, n+1)],
            "Unexpected slot set")
    return {c["slot"]: c for c in slots}


def export(job, plan, slot, boot_id):
    """Verify the slot before permitting the host to remove this guest."""
    slots = _slots(plan)
    require(slot in slots, "Unknown slot")
    return _replay(job, plan, slots[slot], boot_id, write=True)[0]


def prepare(job, plan):
    """Write missing review receipts or verify already sealed exports."""
    host = read(job / "host.json")
    for slot, config in _slots(plan).items():
        _replay(job, plan, config, host["boots"][slot], host, write=True)


def check(job, plan, slot=None):
    slots = _slots(plan)
    host = read(job / "host.json")
    require(host["job_id"] == plan["job_id"] and host["plan_sha256"] == plan["plan_sha256"],
            "Host belongs to another job")
    if slot is None:
        require({p.name for p in (job / "slots").iterdir()} == set(slots)
                and all(set(host[k]) == set(slots) for k in ("exports", "boots", "gates")),
                "Unexpected or missing slot")
    else:
        require(slot in slots, "Unknown slot")
        slots = {slot: slots[slot]}
    results, swaps, citations = {}, [], {}
    for key, config in slots.items():
        _, record, rejected, control = _replay(job, plan, config, host["boots"][key], host, peers=slots.values())
        results[key] = record
        swaps.extend(rejected)
        citations[key] = control
    for field in ("boot_id", "archive_sha256", "proof_sha256"):
        require(len({r[field] for r in results.values()}) == len(results), f"Duplicate {field}")
    gates = [g for r in results.values() for g in r["gates"].values()]
    for field in ("session", "action_id", "capture_sha256"):
        require(len({g[field] for g in gates}) == len(gates), f"Duplicate gate {field}")
    require(len(swaps) == len(results)*(len(results)-1), "Missing swap controls")
    return dict(schema_version=1, job_id=plan["job_id"], plan_sha256=plan["plan_sha256"],
                slots=results, controls=dict(swaps=swaps, citations=citations))
