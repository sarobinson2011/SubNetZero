"""Serial, operator-locked host protocol. Replay consumes the same ordered actions.

An observation is either obtained from an owned Lab or read from the event
stream. The latter path never constructs a Lab or observes the local system.
Only a complete, successful execution can match the offline protocol.
"""
from contextlib import contextmanager
from datetime import datetime, timedelta
from itertools import permutations
import json
import os
import re
import signal
import tempfile
import time
from uuid import UUID

import live_overlap as live
import n_plan
from paired_preflight import digest, pairs_to_object

SECOND = 1_000_000_000
LAUNCH, GATE, RUN, CLEANUP = (s * SECOND for s in (660, 2400, 5400, 600))
NEXT = {"planned": {"attempted"}, "attempted": {"owned", "failed"},
        "owned": {"running", "failed"}, "running": {"held", "failed"},
        "held": {"released", "failed"}, "released": {"held", "complete", "failed"},
        "complete": {"exported", "failed"}, "exported": {"removed", "failed"},
        "failed": {"removed", "residual"}, "residual": {"failed"}, "removed": set()}


def require(test, message):
    if not test:
        raise ValueError(message)


def invalid(value):
    raise ValueError(f"Invalid number: {value}")


def decode(data):
    return json.loads(data, object_pairs_hook=pairs_to_object, parse_float=invalid, parse_constant=invalid)


def lines(path):
    data = path.read_bytes()
    require(not data or data.endswith(b"\n"), f"Incomplete {path.name}")
    return [decode(line) for line in data.splitlines()]


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)


def append(path, value):
    with path.open("ab") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def same(a, b):
    # JSON true/false must not compare equal to counts or timestamps.
    return encoded(a) == encoded(b)


def checksum(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def read_events(job):
    events = []
    last = 0
    for seq, row in enumerate(lines(job / "events.jsonl"), 1):
        now = row["monotonic_ns"]
        require(type(row["seq"]) is int and row["seq"] == seq and type(now) is int and now > last
                and datetime.fromisoformat(row["utc"]).utcoffset() == timedelta(0), "Invalid event chronology")
        require(row["event"].startswith("host."), "Unrecognized host event")
        require(type(row["observed_ns"]) is int and last <= row["observed_ns"] <= now,
                "Host observation outside event sequence")
        events.append({k: v for k, v in row.items() if k not in ("seq", "utc", "monotonic_ns")})
        last = now
    return events


def snapshot(proof, slot, gate, boot, previous, action=None):
    fixed = {"slot": slot, "gate": gate, "boot_id": boot, "completed": int(gate) - 1,
             "status": 200, "body": live.ITEMS}
    if action is not None:
        fixed["action_id"] = action
    positive = {"workload_pid", "capture_pid", "workload_start", "capture_start",
                "capture_bytes", "held_since_ns", "guest_ns"}
    require(proof.keys() == fixed.keys() | positive | {"session", "capture_sha256"}
            and same({key: proof[key] for key in fixed}, fixed)
            and all(type(proof[key]) is int and proof[key] > 0 for key in positive)
            and proof["workload_pid"] != proof["capture_pid"] and proof["capture_bytes"] > 24
            and checksum(proof["session"]) and checksum(proof["capture_sha256"])
            and 0 <= proof["guest_ns"] - proof["held_since_ns"] < GATE,
            f"Invalid positive gate proof {slot}/{gate}")
    if previous:
        changing = {"guest_ns", "capture_bytes", "capture_sha256"}
        require(all(proof[k] == v for k, v in previous.items() if k not in changing)
                and previous["guest_ns"] < proof["guest_ns"]
                and previous["capture_bytes"] <= proof["capture_bytes"]
                and (previous["capture_bytes"] < proof["capture_bytes"]
                     or previous["capture_sha256"] == proof["capture_sha256"]),
                f"Continuity lost at {slot}/{gate}")


class Protocol:
    def __init__(self, job, plan, emit=None):
        self.job, self.plan, self.emit = job, plan, emit
        self.identity = {"job_id": plan["job_id"], "plan_sha256": plan["plan_sha256"]}
        self.configs = {c["slot"]: c for c in plan["slots"]}
        self.graduation = plan["request"]["mode"] == "graduation"
        self.first = list(self.configs)[:2] if self.graduation else list(self.configs)
        self.states = dict.fromkeys(self.configs, "planned")
        self.boots, self.owners, self.exports, self.gates = {}, {}, {}, {}
        self.errors, self.attempts, self.journal, self.outcomes, self.inventories = [], [], [], [], []
        self.admissions, self.children, self.may_finish = [], set(), set()
        self.peak = self.serial = self.now = 0
        self.replay = emit is None
        self.prefix = "h"
        self.stop = None
        self.cleaning = False
        self.limits = {}
        self.quarantine = set()
        self.labs = {}
        self.events = read_events(job) if self.replay else []
        self.journal_path = job / "ownership.jsonl"
        self.inventory_path = job / "inventories"

    def lab(self, slot):
        if slot not in self.labs:
            from n_vm import Lab
            self.labs[slot] = Lab(self.job, self.plan, self.configs[slot], self.guard)
        return self.labs[slot]

    def event(self, kind, slot=None, observe=None, **fields):
        """Assign an ID to every host action. Acknowledgements cite the request ID."""
        self.serial += 1
        row = dict(event="host." + kind, action_id=f"{self.prefix}{self.serial:06d}", **self.identity, **fields)
        if slot is not None:
            row["slot"] = slot
        if self.replay:
            require(self.serial <= len(self.events), f"Missing host event {kind}")
            recorded = self.events[self.serial - 1]
            self.now = recorded["observed_ns"]
            if observe is not None:
                row["proof"] = recorded["proof"]
            row["observed_ns"] = self.now
            require(same(row, recorded), f"Unexpected host event {self.serial}, expected {kind}")
        else:
            if observe is not None:
                self.guard()
                row["proof"] = observe()
            self.now = row["observed_ns"] = time.monotonic_ns()
            try:
                self.emit(**row)
            except Exception as exc:
                # A full disk or lost log stream must stop admission without
                # preventing best-effort cleanup of previously proved owners.
                if not self.cleaning:
                    raise
                self.problem("cleanup event " + kind, exc)
        # A deadline forbids further operations on the resource. We still
        # need to finish writing the record that identifies the residual.
        failure_record = self.cleaning and kind == "state" and fields["state"] in ("failed", "residual")
        if self.limits and not failure_record:
            self.guard()
        return row

    def state(self, slot, state):
        old = self.states[slot]
        require(state in NEXT[old], f"Illegal {slot} transition {old} -> {state}")
        row = self.event("state", slot, state=state, previous=old,
                         boot_id=self.boots.get(slot), owner_sha256=self.owners.get(slot),
                         vm_name=self.configs[slot]["vm_name"])
        if not self.replay:
            try:
                append(self.journal_path, row)
            except OSError as exc:
                if not self.cleaning:
                    raise
                self.problem("cleanup journal " + slot, exc)
        self.journal.append(row)
        self.states[slot] = state
        if state == "attempted":
            self.attempts.append(slot)

    def guard(self):
        """Called while every child runs, including synchronous VM operations."""
        if not self.cleaning:
            require(self.stop is None, f"Interrupted by {self.stop}")
            for slot in self.children:
                rc = self.labs[slot].poll()
                require(rc is None or (slot in self.may_finish and rc == 0),
                        f"Child {slot} exited prematurely or failed (exit {rc})")
        which = min(self.limits, key=self.limits.get)
        remaining = self.limits[which] - (self.now if self.replay else time.monotonic_ns())
        require(remaining > 0, f"{which} deadline exceeded")
        return remaining / SECOND

    @contextmanager
    def signals(self):
        # Defer interruption until a safe checkpoint, including within a VM
        # call. Never break a journal append halfway through its write.
        def interrupt(number, _frame):
            self.stop = signal.Signals(number).name
        old = {s: signal.signal(s, interrupt) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        try:
            yield
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)

    def observe(self):
        # The read-only inventory adapter may block in a subprocess or pipe.
        # Continue polling the other children while it is running.
        interval = min(self.guard(), 0.5)
        old = signal.signal(signal.SIGALRM, lambda *_: self.guard())
        try:
            signal.setitimer(signal.ITIMER_REAL, interval, interval)
            return n_plan.observe(self.plan)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)

    def record(self, path, value):
        if self.replay:
            require(same(decode(path.read_bytes()), value), f"Changed {path.name}")
        else:
            save(path, value)

    def inventory(self, stage, resident, adding=0):
        if adding:
            for slot in resident:
                self.owner(slot, "admit")
        path = self.inventory_path / (stage + ".json")
        if self.replay:
            value = decode(path.read_bytes())
        else:
            value = self.observe()
            save(path, value)
        self.inventories.append(path.name)
        row = self.event("inventory", phase=stage, inventory_sha256=digest(value),
                         path=f"inventories/{path.name}", resident=resident, adding=adding)
        decision = {"action_id": row["action_id"], "phase": stage, "resident": resident,
                    "adding": adding, "inventory_sha256": row["inventory_sha256"]}
        try:
            decision["capacity"] = n_plan.reconcile(self.plan, value, resident, adding)
        except Exception as exc:
            decision["error"] = str(exc)
            raise
        finally:
            self.admissions.append(decision)
            if not self.replay:
                self.record(self.job / "admission.json", self.admissions)
        names = {c["vm_name"] for c in self.configs.values()}
        observed = {vm["name"] for vm in value["instances"]} & names
        require(observed == {self.configs[s]["vm_name"] for s in resident}, "Resident inventory mismatch")
        self.peak = max(self.peak, len(observed))

    def owner(self, slot, phase, allow_absent=False):
        row = self.event("inspect", slot, lambda: self.lab(slot).inspect(), phase=phase)["proof"]
        if allow_absent and row["state"] == "absent":
            return False
        try:
            boot, marker = row["boot_id"], row["owner_sha256"]
            require(row.keys() == {"state", "boot_id", "mounts", "reason", "owner_sha256"}
                    and row["state"] == "owned" and row["mounts"] == {} and checksum(marker)
                    and str(UUID(boot)) == boot and UUID(boot).version == 4
                    and boot != self.plan["inventory"]["host"]["boot_id"]
                    and self.boots.get(slot, boot) == boot and self.owners.get(slot, marker) == marker
                    and all(boot != b for s, b in self.boots.items() if s != slot)
                    and all(marker != m for s, m in self.owners.items() if s != slot),
                    f"Unknown ownership, boot or mounts for {slot}: {row.get('reason')}")
        except Exception:
            self.quarantine.add(slot)
            raise
        self.boots[slot], self.owners[slot] = boot, marker
        return True

    def launch(self, slot, resident, adding):
        self.inventory("admit-" + slot, resident, adding)
        self.state(slot, "attempted")
        self.limits["launch " + slot] = self.now + LAUNCH
        boot = self.event("launch", slot, lambda: self.lab(slot).launch())["proof"]
        del self.limits["launch " + slot]
        self.boots[slot] = boot
        self.owner(slot, "launched")
        self.state(slot, "owned")

    def start(self, slot):
        self.event("start", slot)
        self.limits["gate " + slot] = self.now + GATE
        if not self.replay:
            self.guard()
            self.lab(slot).start()
            self.children.add(slot)
        self.state(slot, "running")

    def wait(self, slot, gate):
        while True:
            self.guard()
            proof = self.lab(slot).sample(gate)
            if proof is not None:
                return proof
            time.sleep(min(0.5, self.guard()))

    def sample(self, slot, gate, phase):
        first = self.states[slot] != "held"
        read = (lambda: self.wait(slot, gate)) if first else (lambda: self.lab(slot).sample(gate))
        proof = self.event("sample", slot, read, gate=gate, phase=phase)["proof"]
        require(isinstance(proof, dict), f"{slot}/{gate} no longer held")
        samples = self.gates.setdefault(slot, {}).setdefault(gate, {"samples": []})["samples"]
        snapshot(proof, slot, gate, self.boots[slot], samples[-1] if samples else None)
        if first:
            require(all(rec["samples"][0]["session"] != proof["session"] for gates in self.gates.values()
                        for rec in gates.values() if rec["samples"]), "Capture session reused")
            self.state(slot, "held")
        samples.append(proof)

    def isolate(self, source, peer, gates):
        proof = self.event("isolation", source, lambda: self.lab(source).isolate(self.lab(peer)),
                           peer=peer)["proof"]
        config = self.configs[peer]
        web, = live.addresses(config, "dmz_cidr", 10)
        db, = live.addresses(config, "backend_cidr", 20)
        expected = {"slot": source, "peer": peer, "boot_id": self.boots[source],
                    "peer_boot_id": self.boots[peer], "gate": gates[source], "peer_gate": gates[peer],
                    "status": 200, "body": live.ITEMS}
        targets = proof["targets"]
        require(same(proof, dict(expected, targets=targets)) and len(targets) == 2
                and all(r["target"] == address and r["connected"] is False
                        and isinstance(r["error"], str) and r["error"]
                        for r, address in zip(targets, ([web, 8080], [db, 5432]))),
                f"Isolation proof failed {source} -> {peer}")

    def release(self, slot, gate):
        action = self.event("release", slot, gate=gate)["action_id"]
        final = gate != "01" or (self.graduation and slot == "03")
        if final:
            self.may_finish.add(slot)
        ack = self.event("ack", slot, lambda: self.lab(slot).release(gate, action), gate=gate)["proof"]
        record = self.gates[slot][gate]
        snapshot(ack, slot, gate, self.boots[slot], record["samples"][-1], action)
        record["ack"] = ack
        self.state(slot, "released")
        self.limits["gate " + slot] = self.now + GATE

    def window(self, phase, gates):
        # The second window reads 03's positive proof before resampling 02.
        for slot, gate in gates.items():
            self.sample(slot, gate, phase)
        self.inventory(phase, sorted(gates))
        for source, peer in permutations(gates, 2):
            self.isolate(source, peer, gates)
        for slot, gate in gates.items():
            self.sample(slot, gate, phase + "-confirmed")
        for slot, gate in gates.items():
            self.release(slot, gate)

    def finish(self, slot):
        done = self.event("complete", slot, lambda: self.wait(slot, "done"))["proof"]
        require(same(done, {"slot": slot, "boot_id": self.boots[slot], "completed": 12, "gate": "done"}),
                f"{slot} missing completion proof")
        if not self.replay:
            require(self.lab(slot).poll() == 0, f"{slot} did not exit successfully")
            self.children.remove(slot)
        del self.limits["gate " + slot]
        self.state(slot, "complete")
        exported = self.event("export", slot, lambda: self.lab(slot).export())["proof"]
        path = self.job / self.configs[slot]["evidence_path"] / "evidence.tar.gz"
        require(same(exported, {"score": 12, "cases": 12, "boot_id": self.boots[slot],
                                "archive_sha256": live.digest(path)}), f"Incomplete export {slot}")
        self.exports[slot] = exported
        self.state(slot, "exported")

    def remove(self, slot):
        self.owner(slot, "before-remove")
        self.event("remove", slot)
        # An error after a stop can mean that fresh ownership can no longer
        # be proved. Never issue a second deletion in this attempt.
        self.quarantine.add(slot)
        absent = self.event("removed", slot, lambda: self.lab(slot).remove())["proof"]
        require(same(absent, dict(state="absent", boot_id=None, mounts=None, owner_sha256=None, reason="")),
                f"Removal of {slot} unverified")
        self.quarantine.remove(slot)
        self.state(slot, "removed")
        self.outcomes.append({"slot": slot, "outcome": "removed"})

    def exercise(self):
        for i, slot in enumerate(self.first):
            self.launch(slot, self.first[:i], len(self.first) - i)
        for slot in self.first:
            self.start(slot)
        self.window("initial", dict.fromkeys(self.first, "01"))
        survivors = self.first[1:]
        for slot in survivors:
            self.sample(slot, "06", "hold")
        self.sample("01", "12", "barrier")
        self.release("01", "12")
        self.finish("01")
        for slot in survivors:
            self.sample(slot, "06", "before-removal")
        self.remove("01")
        for slot in survivors:
            self.sample(slot, "06", "after-removal")
        self.inventory("after-removal", survivors)
        if self.graduation:
            self.launch("03", survivors, 1)
            self.start("03")
            self.window("replacement", {"03": "01", "02": "06"})
        else:
            for slot in survivors:
                self.release(slot, "06")
        for slot in list(self.configs)[1:]:
            self.finish(slot)
        require(self.peak == len(self.first), "Peak residency not demonstrated")
        self.guard()

    def problem(self, label, exc):
        self.errors.append(f"{label}: {type(exc).__name__}: {exc}")

    def attempt(self, label, call):
        try:
            call()
            return True
        except (Exception, KeyboardInterrupt) as exc:
            self.problem(label, exc)
            return False

    def fail_slot(self, slot):
        if self.states[slot] != "failed":
            self.state(slot, "failed")
        if slot in self.quarantine:
            raise ValueError("Ownership, launch identity or removal uncertain")
        if not self.owner(slot, "failed", allow_absent=True):
            self.state(slot, "removed")
            self.outcomes.append({"slot": slot, "outcome": "already absent"})
            return
        if slot not in self.exports:
            # A failed/missing export cannot prevent the next ownership
            # check or consume the whole allowance for scoped removal.
            remaining = self.guard()
            self.limits["salvage"] = time.monotonic_ns() + int(min(35, remaining / 3) * SECOND)
            try:
                self.attempt("partial export " + slot, lambda: self.event(
                    "partial", slot, lambda: self.lab(slot).export(partial=True)))
            finally:
                del self.limits["salvage"]
        self.remove(slot)

    def cleanup(self, recovery=False):
        self.cleaning = True
        self.limits.clear()
        self.event("cleanup", recovery=recovery)
        self.cleanup_start = self.now
        absolute = self.started + (0 if recovery else RUN) + CLEANUP
        self.limits["cleanup"] = min(self.now + CLEANUP, absolute)
        pending = [s for s in reversed(self.attempts) if self.states[s] != "removed"]
        if self.errors:
            self.attempt("failure record", lambda: self.event("failure", error=self.errors[0]))
        if not self.replay:
            # Stop only this worker's controller subprocesses, never a PID
            # read from disk. Recovered VMs must independently prove ownership.
            for slot in pending:
                if slot in self.labs:
                    self.attempt("controller " + slot, self.labs[slot].cancel)
        for i, slot in enumerate(pending):
            if self.replay:
                self.remove(slot)
                continue
            remaining = self.limits["cleanup"] - time.monotonic_ns()
            self.limits["teardown " + slot] = time.monotonic_ns() + max(
                0, remaining - min(30 * SECOND, remaining // 6)) // (len(pending) - i)
            try:
                operation = self.fail_slot if self.errors or recovery else self.remove
                if not self.attempt("cleanup " + slot, lambda: operation(slot)):
                    self.outcomes.append({"slot": slot, "outcome": "residual or uncertain",
                                          "detail": self.errors[-1]})
                    if self.states[slot] != "failed":
                        self.attempt("failure state " + slot, lambda: self.state(slot, "failed"))
                    self.attempt("residual state " + slot, lambda: self.state(slot, "residual"))
            finally:
                del self.limits["teardown " + slot]
        phase = self.prefix + "-restored" if recovery else "restored"
        restored = True
        if self.replay:
            self.inventory(phase, [])
        else:
            restored = self.attempt("inventory restoration", lambda: self.inventory(phase, []))
            if self.stop and not any(self.stop in msg for msg in self.errors):
                self.errors.append("Interrupted by " + self.stop)
        residuals = [s for s in self.attempts if self.states[s] != "removed"]
        try:
            self.event("finished", restored=restored, residuals=residuals)
        except Exception as exc:
            if self.replay:
                raise
            self.problem("cleanup deadline or final event", exc)
            self.now = time.monotonic_ns()
        cleanup = {**self.identity, "schema_version": 1, "recovery": recovery,
                   "restored": restored, "residuals": residuals, "outcomes": self.outcomes,
                   "errors": self.errors, "cleanup_started_ns": self.cleanup_start,
                   "cleanup_deadline_ns": self.limits["cleanup"], "finished_ns": self.now}
        host = {**cleanup, "states": self.states, "boots": self.boots, "exports": self.exports,
                "peak": self.peak, "gates": self.gates, "started_ns": self.started,
                "deadline_ns": self.started + (CLEANUP if recovery else RUN)}
        self.record(self.job / "cleanup.json", cleanup)
        self.record(self.job / "host.json", host)
        if self.errors or residuals or not restored:
            raise ValueError(" | ".join(self.errors) or "Unverified cleanup")
        return host

    def begin(self):
        self.event("begin")
        self.started = self.now
        self.limits["run"] = self.started + RUN

    def restore_journal(self):
        rows = lines(self.journal_path)
        for row in rows:
            slot = row["slot"]
            previous, state = row["previous"], row["state"]
            require(all(row[k] == v for k, v in self.identity.items()) and row["event"] == "host.state"
                    and slot in self.configs and row["vm_name"] == self.configs[slot]["vm_name"]
                    and previous == self.states[slot] and state in NEXT[previous],
                    "Job identity or ownership journal differs")
            for field, registry in (("boot_id", self.boots), ("owner_sha256", self.owners)):
                value = row[field]
                require(registry.get(slot, value) == value, "Ownership journal identity changed")
                if value is not None:
                    registry[slot] = value
            if state == "attempted":
                self.attempts.append(slot)
            self.states[slot] = state
        require(self.attempts == list(self.configs)[:len(self.attempts)], "Unexpected launch order")
        self.prefix = f"r{len(lines(self.job / 'events.jsonl'))}-"
        self.journal = rows


def local(job, plan):
    n_plan.validate(plan)
    require(job.resolve() == job and str(job) == plan["request"]["job_root"]
            and job.stat().st_uid == os.getuid() and not job.stat().st_mode & 0o077,
            "Unsafe job root or wrong plan")
    for name in ("ownership.jsonl", "events.jsonl", "inventories", "slots", ".private"):
        require(not (job / name).is_symlink(), f"Linked {name}")


def run(job, plan, emit):
    local(job, plan)
    require(not (job / "slots").exists(), "Slot paths already occupied")
    protocol = Protocol(job, plan, emit)
    with protocol.signals():
        protocol.inventory_path.mkdir(mode=0o700)
        protocol.journal_path.touch(mode=0o600, exist_ok=False)
        protocol.begin()
        try:
            protocol.exercise()
        except (Exception, KeyboardInterrupt) as exc:
            protocol.problem("exercise", exc)
        return protocol.cleanup()


def recover(job, plan, emit):
    local(job, plan)
    protocol = Protocol(job, plan, emit)
    protocol.restore_journal()
    admission = job / "admission.json"
    if admission.is_file() and not admission.is_symlink():
        protocol.admissions = decode(admission.read_bytes())
    with protocol.signals():
        protocol.event("recover")
        protocol.started = protocol.now
        protocol.limits["recovery"] = protocol.now + CLEANUP
        observed = protocol.observe()
        require(observed["host"] == plan["inventory"]["host"], "Recovery host differs")
        save(protocol.inventory_path / (protocol.prefix + "-before.json"), observed)
        return protocol.cleanup(recovery=True)


def verify(job, plan):
    """Replay successful histories. A recovery is never a qualifying run."""
    n_plan.validate(plan)
    try:
        protocol = Protocol(job, plan)
        protocol.begin()
        protocol.exercise()
        host = protocol.cleanup()
        require(protocol.serial == len(protocol.events), "Unexpected extra action")
        require(same(protocol.journal, lines(protocol.journal_path)), "Ownership journal differs")
        require(set(protocol.inventories) == {p.name for p in protocol.inventory_path.iterdir()},
                "Inventory coverage differs")
        protocol.record(job / "admission.json", protocol.admissions)
        return host
    except (AttributeError, IndexError, KeyError, TypeError, OSError) as exc:
        raise ValueError(f"Malformed host observations: {exc}") from exc
