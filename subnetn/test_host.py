"""Offline lifecycle simulations. Usage: test_host.py /absolute/app.pyz [new-traces-dir]."""
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil
import signal
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

PYZ = Path(sys.argv[1]).resolve()
TRACES = Path(sys.argv[2]) if len(sys.argv) > 2 else None
FIXTURES = Path(__file__).resolve().parent / "examples"
sys.path.insert(0, str(PYZ))
sys.argv[0] = str(PYZ)
import n_host as host
import n_plan

PACKAGE = sha256(PYZ.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def digest(value):
    return sha256(value.encode()).hexdigest()


class World:
    """Virtual monotonic clock, owned guest state and inventory. No VM operations."""
    def __init__(self, job, scenario, size):
        self.job, self.scenario = job, scenario
        self.now, self.seq = host.SECOND, 0
        self.resident, self.launches, self.deletes, self.acks = {}, [], [], []
        self.hold, self.slow, self.exits = {}, 0, {}
        self.inventory = load(FIXTURES / "inventory.json")
        self.inventory["instances"].append(dict(name="other", state="Stopped", cpu=0, ipv4=[]))
        fixture = "graduation" if size is None else "simultaneous-" + str(size)
        req = dict(load(FIXTURES / (fixture + ".json")), job_root=str(job))
        self.plan = n_plan.offline(req, self.inventory, PACKAGE)
        host.save(job / "plan.json", self.plan)

    def monotonic_ns(self):
        self.now += 1_000_000
        return self.now

    def sleep(self, seconds):
        self.now += int(seconds * host.SECOND)

    def emit(self, event, **fields):
        self.seq += 1
        host.append(self.job / "events.jsonl", dict(fields, event=event, seq=self.seq,
                   monotonic_ns=self.monotonic_ns(), utc="2026-01-01T00:00:00+00:00"))
        if event == "host.state" and fields["state"] == "attempted" and self.scenario == "signal":
            signal.raise_signal(signal.SIGTERM)
        if event == "host.isolation" and self.scenario == "active-signal":
            signal.raise_signal(signal.SIGINT)
        if self.scenario == "log-failure" and event in ("host.sample", "host.cleanup"):
            raise OSError("simulated status write failure")

    def observe(self, plan):
        result = deepcopy(self.inventory)
        for slot, name in self.resident.items():
            result["instances"].append(dict(name=name, state="Running", cpu=2,
                                       ipv4=[f"10.97.0.{int(slot) + 10}"]))
        if self.deletes == ["01"] and self.scenario == "drift":
            result["networks"].append({"name": "unexpected", "type": "bridge"})
        if self.deletes == ["01"] and self.scenario == "capacity":
            result["resources"]["available_memory_bytes"] = 4 * n_plan.GIB - 1
        if self.deletes == ["01", "03", "02"] and self.scenario == "unrelated":
            result["instances"][0]["state"] = "Suspended"
        return n_plan.normalize(result)

    def lab(self, job, plan, config, guard):
        world, slot, scenario = self, config["slot"], self.scenario
        boot = f"00000000-0000-4000-8000-0000000000{slot}"
        folder = job / config["evidence_path"]

        class Guest:
            def launch(self):
                folder.mkdir(parents=True)
                world.launches.append(slot)
                world.resident[slot] = config["vm_name"]
                if scenario == "launch-timeout":
                    world.sleep(660)
                    guard()
                if scenario == "absolute":
                    world.sleep(610)
                if slot == "02" and scenario in ("partial", "unknown"):
                    raise ValueError("partial launch")
                if slot == "03" and plan["request"]["mode"] == "graduation":
                    assert world.deletes == ["01"] and world.resident.keys() == {"02", "03"}
                    assert ("02", "06") not in world.acks
                    if scenario == "child":
                        world.exits["02"] = 8
                        guard()
                    if scenario == "hold-timeout":
                        world.sleep(250)
                        guard()
                return boot

            def inspect(self):
                state = "owned" if slot in world.resident else "absent"
                if state == "absent":
                    return dict(state=state, boot_id=None, mounts=None, owner_sha256=None, reason="")
                if scenario == "unknown" and slot == "02":
                    state = "unknown"
                return dict(state=state, boot_id=boot, mounts={}, owner_sha256=digest(slot), reason="fixture")

            def start(self):
                guard()

            def poll(self):
                return world.exits.get(slot)

            def sample(self, gate):
                if slot == "02" and gate == "01" and world.slow < 3:
                    world.slow += 1
                    return None
                if gate == "done":
                    if slot == "01":
                        assert ("02", "06") in world.hold and ("01", "12") in world.acks
                    world.exits[slot] = 0
                    return dict(slot=slot, boot_id=boot, completed=12, gate=gate)
                if scenario == "gate-timeout" and slot == "02" and gate == "01":
                    world.sleep(2400)
                    guard()
                if scenario == "absolute" and slot == "01" and gate == "01" and not world.hold:
                    world.sleep(1800)
                key = slot, gate
                if slot == "02" and gate == "06" and key not in world.hold and scenario == "absolute":
                    world.sleep(900)
                if slot == "02" and gate == "06" and key in world.hold and not world.deletes:
                    if scenario == "hold-timeout" and not getattr(world, "delayed", False):
                        world.delayed = True
                        world.sleep(2200)
                now = world.monotonic_ns()
                held = world.hold.setdefault(key, now)
                process = 333 if scenario == "continuity" and world.deletes else 222
                return dict(slot=slot, boot_id=boot, completed=int(gate) - 1, gate=gate,
                            status=200, body=host.live.ITEMS, workload_pid=123, workload_start=process,
                            capture_pid=124, capture_start=345, session=digest(slot + gate),
                            guest_ns=now, held_since_ns=held, capture_bytes=4096, capture_sha256=digest("pcap"))

            def release(self, gate, action):
                if gate == "01" and slot in ("01", "02"):
                    assert world.slow == 3
                if gate == "12":
                    assert ("02", "06") in world.hold
                if scenario == "absolute" and slot == "03":
                    world.sleep(950)
                    guard()
                world.acks.append((slot, gate))
                return dict(self.sample(gate), action_id=action)

            def isolate(self, peer):
                peer_slot = peer.slot
                cfg = plan["slots"][int(peer_slot) - 1]
                web, = host.live.addresses(cfg, "dmz_cidr", 10)
                db, = host.live.addresses(cfg, "backend_cidr", 20)
                targets = [dict(target=[ip, port], connected=False, error="denied") for ip, port in
                           ((web, 8080), (db, 5432))]
                if scenario == "isolation":
                    targets[0]["connected"] = True
                gates = {"01": "01", "02": "06" if world.deletes else "01", "03": "01"}
                return dict(slot=slot, peer=peer_slot, boot_id=boot, peer_boot_id=peer.inspect()["boot_id"],
                            body=host.live.ITEMS, status=200, targets=targets,
                            gate=gates.get(slot, "01"), peer_gate=gates.get(peer_slot, "01"))

            def export(self, partial=False):
                if partial:
                    return {"partial": True, "archive_sha256": digest("partial")}
                (folder / "evidence.tar.gz").write_text(slot)
                return dict(boot_id=boot, score=11 if scenario == "score" else 12,
                            cases=12, archive_sha256=digest(slot))

            def cancel(self):
                pass

            def remove(self):
                assert self.inspect()["state"] == "owned"
                guard()
                if scenario == "remove" and slot == "03":
                    raise ValueError("cleanup failure")
                if scenario == "teardown-timeout":
                    world.sleep(600)
                    guard()
                world.deletes.append(slot)
                world.resident.pop(slot)
                return self.inspect()

        return type("Simulated", (Guest,), {"slot": slot})()


@contextmanager
def case(scenario, size=None):
    with tempfile.TemporaryDirectory() as folder:
        world = World(Path(folder), scenario, size)
        with patch.object(host, "time", world), patch.object(n_plan, "observe", world.observe), \
             patch.dict(sys.modules, n_vm=SimpleNamespace(Lab=world.lab)):
            yield world
        if TRACES:
            shutil.copytree(folder, TRACES / scenario)


def refused(call, message=""):
    try:
        call()
    except ValueError as exc:
        assert message.lower() in str(exc).lower(), (message, str(exc))
        return
    raise AssertionError("Expected refusal: " + message)


def tamper(w):
    events = w.job / "events.jsonl"
    rows = host.lines(events)

    def change(data):
        events.write_bytes(b"".join(map(host.encoded, data)))
        refused(lambda: host.verify(w.job, w.plan))

    for kind, field, value in (("host.release", "slot", "03"), ("host.ack", "gate", "06"),
                               ("host.sample", "monotonic_ns", 0), ("host.inspect", "action_id", "x")):
        data = deepcopy(rows)
        next(row for row in data if row["event"] == kind)[field] = value
        change(data)
    for field, value in (("capture_bytes", 1000), ("boot_id", "other"), ("completed", 6),
                         ("session", digest("new")), ("workload_start", 444), ("capture_pid", 1)):
        data = deepcopy(rows)
        next(row for row in data if row.get("phase") == "after-removal")["proof"][field] = value
        change(data)
    data = deepcopy(rows)
    data.append(dict(data[-1], seq=len(data)+1))
    change(data)
    events.write_bytes(b"".join(map(host.encoded, rows)))
    for path in ("ownership.jsonl", "inventories/admit-03.json", "admission.json",
                 "cleanup.json", "host.json", "slots/03/evidence.tar.gz"):
        file = w.job / path
        original = file.read_bytes()
        file.write_bytes(b"{}\n")
        refused(lambda: host.verify(w.job, w.plan))
        file.write_bytes(original)
    host.verify(w.job, w.plan)
    print("PASS changed events, causal acknowledgements, continuity, ownership, inventory, archive and receipts")


def success(size):
    name = "graduation" if size is None else "simultaneous-" + str(size)
    with case(name, size) as w:
        report = host.run(w.job, w.plan, w.emit)
        assert host.verify(w.job, w.plan) == report
        assert report["peak"] == (size or 2) and len(report["exports"]) == (size or 3)
        assert not w.resident and w.deletes == ["01", *reversed(w.launches[1:])]
        rows = host.lines(w.job / "events.jsonl")
        pairs = [(r["slot"], r["peer"]) for r in rows if r["event"] == "host.isolation"]
        if size is None:
            assert pairs == [("01", "02"), ("02", "01"), ("03", "02"), ("02", "03")]
            tamper(w)
        else:
            assert len(set(pairs)) == size * (size - 1)
        print("PASS", name, "peak", report["peak"], "events", w.seq, "directions", len(pairs))


def failure(scenario, reason):
    with case(scenario) as w:
        refused(lambda: host.run(w.job, w.plan, w.emit), reason)
        report = load(w.job / "host.json")
        assert report["errors"] and report["cleanup_deadline_ns"] - report["cleanup_started_ns"] <= host.CLEANUP
        refused(lambda: host.verify(w.job, w.plan))
        if scenario in ("partial", "isolation", "score", "active-signal", "log-failure"):
            assert not w.acks or scenario == "score"
            assert w.deletes == ["02", "01"]
        if scenario in ("drift", "capacity", "continuity"):
            assert w.launches == ["01", "02"]
        if scenario == "child":
            assert w.deletes == ["01", "03", "02"] and ("03", "01") not in w.acks
        if scenario == "signal":
            assert not w.launches
        if scenario == "unrelated":
            assert not report["restored"]
        if scenario in ("remove", "unknown"):
            assert len(w.resident) == 1 and report["residuals"] == list(w.resident)
            before = list(w.deletes)
            if scenario == "unknown":
                refused(lambda: host.recover(w.job, w.plan, w.emit), "ownership")
                assert before == w.deletes
            w.scenario = "repaired"
            forged = dict(w.plan, job_id="wrong")
            refused(lambda: host.recover(w.job, forged, w.emit))
            journal = w.job / "ownership.jsonl"
            original = journal.read_bytes()
            journal.write_bytes(original.replace(w.plan["job_id"].encode(), b"wrong"))
            refused(lambda: host.recover(w.job, w.plan, w.emit), "journal")
            journal.write_bytes(original)
            assert before == w.deletes
            for _ in range(2):
                assert host.recover(w.job, w.plan, w.emit)["restored"]
            assert len(w.deletes) == len(before) + 1 and not w.resident
            refused(lambda: host.verify(w.job, w.plan))
        elif scenario == "teardown-timeout":
            assert report["residuals"] and w.resident
            assert all(report["states"][s] == "residual" for s in w.resident)
        else:
            assert not w.resident
        print("PASS refusal", scenario, "removed", w.deletes, "original residuals", report["residuals"])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required for test execution")
    if TRACES:
        TRACES.mkdir(mode=0o700)
    with case("occupied") as existing:
        (existing.job / "slots").mkdir()
        refused(lambda: host.run(existing.job, existing.plan, existing.emit), "occupied")
        assert not existing.launches
        print("PASS occupied slot tree blocked before launch")
    success(None)
    for count in range(2, 9):
        success(count)
    for condition, expected in (("partial", "partial launch"), ("signal", "SIGTERM"),
                                ("active-signal", "SIGINT"), ("log-failure", "status write failure"),
                                ("isolation", "Isolation"), ("score", "export"),
                                ("child", "Child 02"), ("unknown", "ownership"),
                                ("remove", "cleanup failure"), ("drift", "inventory drift"),
                                ("unrelated", "inventory drift"), ("capacity", "memory"),
                                ("continuity", "continuity"), ("launch-timeout", "launch 01"),
                                ("gate-timeout", "gate"), ("hold-timeout", "gate 02"),
                                ("absolute", "run deadline"), ("teardown-timeout", "deadline")):
        failure(condition, expected)
