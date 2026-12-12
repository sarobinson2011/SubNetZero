"""Owned, bounded Multipass operations for one SubNetN slot.

The caller holds the operator lock. Commit a private ownership digest before
launch. Neither a name nor a past success alone authorises a mutation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from zipfile import ZipFile

import live_overlap as live
import paired_preflight as paired
from vm import require

BOOT = "/proc/sys/kernel/random/boot_id"
MARKER = "/etc/subnetn-owner"
REMOTE = "subnetzero-guest-evidence.tar.gz"
ROOT = 'cd "$HOME/subnettwo-lab"\n'
BEGIN = ROOT + """for marker in /tmp/diag-{ready,mid,last,go,resume,finish,progress,pid}; do
    [[ ! -e $marker && ! -L $marker ]]
done
exec bash ./guest.sh diagnostic"""
CASES = [f"case-{i:02d}" for i in range(1, 13)]

# Best effort after interruption. Preserve the existing held session's
# capture if it has not yet been exported by the guest EXIT trap.
SALVAGE = ROOT + """umask 077
mkdir -p partial
if [[ -f /tmp/diag-progress ]]; then cp /tmp/diag-progress partial/; fi
for held in output/diagnostic/private/raw/private/case-*/held.json; do
    [[ -f $held && ! -e ${held%/*}/released.json ]] || continue
    id=$(python3 -IB -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$held") || continue
    [[ $id =~ ^[a-f0-9]{64}$ ]] || continue
    timeout 5 sudo -n docker --host unix:///var/run/docker.sock exec "$id" cat /tmp/denial.pcap \
        >"partial/$id.pcap" 2>"partial/$id.log" || true
done
tar -czf "$HOME/subnetn-partial.tar.gz" output partial || [[ $? == 1 ]]"""

# Replay runs in a child so the deadlines and peer supervision apply to
# CPU-bound work too. Its only executable input is the pinned zipapp.
REVIEW = """import json, sys
from pathlib import Path
_, app, job, slot, boot = sys.argv
sys.path.insert(0, app)
sys.argv[0] = app
import n_plan, n_review
plan = json.load(sys.stdin)
n_plan.validate(plan)
print(json.dumps(n_review.export(Path(job), plan, slot, boot)))
"""


def _json(text):
    return json.loads(text, object_pairs_hook=paired.pairs_to_object)


def _private(path):
    info = path.stat()
    require(path.resolve() == path and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            f"Unsafe owner or mode for {path.name}")


def _create(path, record):
    """Publish a durable record once. Never replace an earlier attempt."""
    _private(path.parent)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        json.dump(record, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.link(stream.name, path)
    finally:
        os.unlink(stream.name)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(path):
    _private(path.parent)
    _private(path)
    require(path.is_file() and path.stat().st_nlink == 1, "Unsafe ownership record")
    return _json(path.read_text())


def _kill(process):
    if process and process.poll() is None:
        process.kill()
        process.poll()


class SupervisorStop(ValueError):
    """The caller's deadline, interruption or another controller's failure."""


class Lab:
    def __init__(self, job, plan, config, guard):
        self.job, self.plan, self.config, self.guard = Path(job), plan, config, guard
        self.slot, self.name = config["slot"], config["vm_name"]
        self.output = self.job / "slots" / self.slot
        self.private = self.job / ".private"
        require(self.job == self.job.resolve() == Path(plan["request"]["job_root"])
                and self.output.resolve() == self.output and self.private.resolve() == self.private
                and re.fullmatch(r"0[1-8]", self.slot)
                and config in plan["slots"] and config["job_id"] == plan["job_id"]
                and config["evidence_path"] == f"slots/{self.slot}"
                and self.name == f"snn-{plan['request']['cohort']}-{self.slot}"
                and re.fullmatch(r"snn-[a-z][a-z0-9]{0,11}-0[1-8]", self.name),
                "VM does not belong to this local plan")
        self.record = self.private / f"{self.name}.json"
        self.boot_record = self.private / f"{self.name}-boot.json"
        self.identity = {"job_id": plan["job_id"], "plan_sha256": plan["plan_sha256"],
                         "slot": self.slot, "vm_name": self.name, "config_sha256": paired.digest(config)}
        self.process = None
        self.boot = self.held = self.uncertain = None

    def _log(self, operation, **details):
        if not self.output.is_dir():
            return
        _private(self.output)
        path = self.output / "multipass.log"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as log:
            require(os.fstat(fd).st_nlink == 1, "Unsafe Multipass log")
            print(json.dumps({"utc": live.timestamp(), "monotonic_ns": time.monotonic_ns(),
                              "operation": operation, **details}, sort_keys=True), file=log)

    def _remaining(self):
        try:
            return self.guard()
        except ValueError as exc:
            raise SupervisorStop(str(exc)) from exc

    def _command(self, command, op, limit, payload=None):
        deadline = time.monotonic() + min(limit, self._remaining())
        require(time.monotonic() < deadline, f"{op} deadline elapsed")
        self._log(op, phase="begin")
        child = subprocess.Popen(command, stdin=subprocess.PIPE if payload else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            while True:
                remaining = min(self._remaining(), deadline - time.monotonic())
                require(remaining > 0, f"{self.name} {op} timed out")
                try:
                    out, err = child.communicate(input=payload, timeout=min(0.5, remaining))
                    break
                except subprocess.TimeoutExpired:
                    payload = None  # continue buffered communication
            self._remaining()
        except BaseException:
            _kill(child)
            raise
        # Launch can echo malformed cloud-init on error. Never log its streams.
        detail = "" if op == "launch" else err.decode(errors="replace").strip()[-512:]
        self._log(op, phase="end", rc=child.returncode, detail=detail)
        require(child.returncode == 0, f"{self.name} {op} failed ({child.returncode}) {detail}")
        return out.decode()

    def _mp(self, *args, limit=45, payload=None):
        return self._command(("multipass", *args), args[0], limit, payload)

    def _guest(self, *args, limit=45):
        return self._mp("exec", self.name, "--", *args, limit=limit)

    def _lab(self, *args):
        return self._guest("bash", "-ec", ROOT + 'exec "$@"', "subnetn", *args)

    def _state(self):
        data = _json(self._mp("list", "--format", "json"))
        states = {row["name"]: row["state"] for row in data["list"]}
        require(not data.get("errors") and isinstance(data["list"], list)
                and len(states) == len(data["list"]) and all(states) and all(states.values()),
                "Invalid Multipass instance list")
        return states.get(self.name)

    def _info(self):
        data = _json(self._mp("info", self.name, "--format", "json"))
        require(not data.get("errors") and set(data["info"]) == {self.name}, "Invalid VM information")
        return data["info"][self.name]

    def inspect(self):
        result = dict(state="unknown", boot_id=None, mounts=None, reason="", owner_sha256=None)
        if self.uncertain:
            return dict(result, reason=self.uncertain)
        try:
            state = self._state()
            # A killed launch client need not stop daemon-side work. Recheck
            # an apparently absent partial attempt before declaring it gone.
            if (state is None and self.boot is None and self.record.exists()
                    and not self.boot_record.exists()):
                for _ in range(4):
                    time.sleep(min(0.5, self._remaining()))
                state = self._state()
            if state is None:
                return dict(result, state="absent")
            require(state == "Running", f"Cannot prove ownership in state {state}")
            owner = _read(self.record)
            expected = owner["owner_sha256"]
            require(owner == dict(self.identity, owner_sha256=expected)
                    and re.fullmatch("[0-9a-f]{64}", expected), "Ownership record differs from plan")
            info = self._info()
            require(info["state"] == state and info["mounts"] in (None, {}, []),
                    "Expected a running guest without host mounts")
            check = self._guest("bash", "-ec", f"sha256sum {MARKER}\ncat {BOOT}")
            marker, boot = check.splitlines()
            require(secrets.compare_digest(marker, f"{expected}  {MARKER}"), "VM ownership differs")
            require(str(uuid.UUID(boot)) == boot and uuid.UUID(boot).version == 4, "Invalid guest boot")
            if self.boot_record.exists() or self.boot_record.is_symlink():
                require(_read(self.boot_record) == {"owner_sha256": expected, "boot_id": boot},
                        "Persisted guest boot differs")
            require(self.boot in (None, boot), "VM rebooted")
            self.boot = boot
            self._log("owner", owner_sha256=expected, boot_id=boot, mounts={})
            return dict(result, state="owned", boot_id=boot, mounts={}, owner_sha256=expected)
        except SupervisorStop:
            raise  # Permit a fresh check under the cleanup deadline.
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            self.uncertain = str(exc) or "Ownership not verified"
            return dict(result, reason=self.uncertain)

    def _owned(self):
        obs = self.inspect()
        require(obs["state"] == "owned", f"{self.name} is {obs['state']} {obs['reason']}")
        return obs

    def launch(self):
        _private(self.job)
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.private.mkdir(mode=0o700, exist_ok=True)
        require(self.config["resources"] == paired.RESOURCES, "Unexpected VM budget")
        require(self._state() is None, f"VM exists before launch {self.name}")
        marker = f"{self.plan['job_id']}/{self.name}/{secrets.token_hex(32)}"
        owner = hashlib.sha256(marker.encode()).hexdigest()
        _create(self.record, dict(self.identity, owner_sha256=owner))
        cloud = (f"#cloud-config\nwrite_files:\n  - path: {MARKER}\n"
                 f"    permissions: '0444'\n    content: '{marker}'\n")
        self._mp("launch", "24.04", "--name", self.name, "--cpus", "2", "--memory", "4G",
                 "--disk", "24G", "--cloud-init", "-", "--timeout", "600", limit=660,
                 payload=cloud.encode())
        obs = self._owned()
        _create(self.boot_record, {"owner_sha256": obs["owner_sha256"], "boot_id": self.boot})
        return self.boot

    def _stage(self, tree):
        import n_guest
        tree.mkdir(mode=0o700)
        with ZipFile(Path(sys.argv[0]).resolve()) as package:
            for name in package.namelist():
                if name.startswith("lab/") and not name.endswith("/"):
                    target = tree / name[4:]
                    require(target.resolve().is_relative_to(tree), "Unexpected lab input")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(package.read(name))
        n_guest.render(tree, self.config, self.plan["request"]["mode"])
        self.guard()

    def start(self):
        require(self.process is None and self.boot, "Expected a fresh owned VM")
        self.guard()
        # Snap confinement makes host /tmp unsuitable for Multipass transfer.
        with tempfile.TemporaryDirectory(dir=self.job) as scratch:
            tree = Path(scratch) / "lab"
            self._stage(tree)
            kit = tree.with_suffix(".tar.gz")
            with tarfile.open(kit, "x:gz") as archive:
                archive.add(tree, arcname="subnettwo-lab")
            self._owned()
            self._mp("transfer", str(kit), f"{self.name}:subnettwo-lab.tar.gz", limit=120)
        self._owned()
        self._guest("tar", "--same-permissions", "-xf", "subnettwo-lab.tar.gz")
        self._owned()
        with (self.output / "diagnostic.log").open("xb") as log:
            self.guard()
            self.process = subprocess.Popen(("multipass", "exec", self.name, "--", "bash", "-ec", BEGIN),
                                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)

    def poll(self):
        return self.process.poll() if self.process else None

    def cancel(self):
        _kill(self.process)
        if self.process and self.poll() is None:
            self.process.wait(timeout=min(2, self.guard()))

    def _gate(self, mode, gate, *args):
        require(gate in ("01", "06", "12") and self.process and self.poll() is None,
                "Expected an active controller")
        if mode == "sample":
            self._owned()
        return self._lab("python3", "-IB", "gate.py", mode, gate, *args)

    def sample(self, gate):
        if gate == "done":
            if self.poll() is None:
                return None
            require(self.poll() == 0, f"{self.name} controller failed")
            self._owned()
            require(self._guest("cat", "/tmp/diag-progress").splitlines() == CASES, "Incomplete guest progress")
            return dict(slot=self.slot, gate=gate, boot_id=self.boot, completed=12)
        snapshot = _json(self._gate("sample", gate))
        if snapshot is not None:
            require(snapshot["boot_id"] == self.boot and snapshot["slot"] == self.slot
                    and snapshot["gate"] == gate and snapshot["status"] == 200
                    and snapshot["body"] == live.ITEMS, "Held case differs")
            self.held = gate
        return snapshot

    def release(self, gate, action_id):
        require(gate == self.held and isinstance(action_id, str) and action_id, "No matching held case")
        self._owned()
        ack = _json(self._gate("release", gate, action_id))
        require(ack["action_id"] == action_id and ack["boot_id"] == self.boot
                and ack["slot"] == self.slot and ack["gate"] == gate, "Wrong release acknowledgement")
        self.held = None
        return ack

    def isolate(self, peer):
        require(peer.job == self.job and peer.plan == self.plan and peer.slot != self.slot
                and self.held and peer.held and peer.poll() is None, "Expected co-resident held guests")
        self._owned()
        peer._owned()
        compose = self._gate("compose", self.held).strip()
        require(Path(compose).is_absolute() and Path(compose).name == "docker-compose.yml",
                "Missing held workload compose file")
        observer = ("sudo", "-n", "docker", "--host", "unix:///var/run/docker.sock",
                    "compose", "-p", "steve-vn", "-f", compose, "--env-file", "/dev/null",
                    "exec", "-T", "observer")
        local, = live.addresses(self.config, "dmz_cidr", 10)
        response = self._guest(*observer, "curl", "--noproxy", "*", "-fsS", "--max-time", "8",
                               "--write-out", r"\n%{http_code}", f"http://{local}:8080/items")
        body, status = response.strip().rsplit("\n", 1)
        require(status == "200" and _json(body) == live.ITEMS, "Local items check failed")
        web, = live.addresses(peer.config, "dmz_cidr", 10)
        db, = live.addresses(peer.config, "backend_cidr", 20)
        rows = _json(self._guest(*observer, "python3", "-c", live.CROSS_PROBE, web, db))
        require([row["target"] for row in rows] == [[web, 8080], [db, 5432]]
                and all(row["connected"] is False and row["error"] for row in rows),
                "Peer isolation check failed")
        return dict(slot=self.slot, peer=peer.slot, boot_id=self.boot, peer_boot_id=peer.boot,
                    gate=self.held, peer_gate=peer.held, status=200, body=_json(body), targets=rows)

    def _copy(self, remote, target, limit):
        expected = self._guest("sha256sum", remote).split()[0]
        require(re.fullmatch("[0-9a-f]{64}", expected), "Missing guest archive digest")
        with tempfile.TemporaryDirectory(dir=self.output) as scratch:
            tmp = Path(scratch) / "incoming"
            self._mp("transfer", f"{self.name}:{remote}", str(tmp), limit=limit)
            sha = hashlib.sha256()
            with tmp.open("rb") as stream:
                while data := stream.read(1 << 20):
                    self.guard()
                    sha.update(data)
            require(sha.hexdigest() == expected, "Guest transfer digest differs")
            os.link(tmp, target)
        return expected

    def export(self, partial=False):
        self._owned()
        if partial:
            target = self.output / "partial.tar.gz"
            if target.is_file() and not target.is_symlink():
                return dict(partial=True, archive_sha256=live.digest(target))
            # A failed controller may never reach the guest EXIT trap.
            # Snapshot available logs and evidence before deleting the VM.
            remote = "subnetn-partial.tar.gz"
            self._guest("bash", "-ec", SALVAGE, limit=30)
            return dict(partial=True, archive_sha256=self._copy(remote, target, 45))
        require(self.poll() == 0, "Controller did not complete")
        sha = self._copy(REMOTE, self.output / "evidence.tar.gz", 180)
        review = (sys.executable, "-IB", "-c", REVIEW, str(Path(sys.argv[0]).resolve()),
                  str(self.job), self.slot, self.boot)
        result = _json(self._command(review, "replay", 600, json.dumps(self.plan).encode()))
        require(result == dict(archive_sha256=sha, boot_id=self.boot, score=12, cases=12),
                "Incomplete exported score or identity")
        return result

    def stop(self):
        # This proof is valid only for the immediate stop/delete transaction
        # under the operator lock. Recovery may never reuse it on a stopped VM.
        obs = self._owned()
        self._mp("stop", self.name, limit=120)
        require(self._state() == "Stopped", "Guest did not stop")
        return obs

    def remove(self):
        obs = self.inspect()
        if obs["state"] == "absent":
            return obs
        require(obs["state"] == "owned", f"Refusing removal of unverified VM {self.name}")
        help_text = self._mp("help", "delete")
        flags = [opt for opt in ("--purge", "--force") if opt in help_text]
        require(flags, "No supported scoped Multipass deletion option")
        self.stop()
        self._mp("delete", *flags, self.name, limit=120)
        final = self.inspect()
        require(final["state"] == "absent", "Removal not confirmed")
        return final
