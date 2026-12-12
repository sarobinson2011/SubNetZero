"""Simulate the Multipass boundary. Only the pinned offline review runs."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch
from uuid import UUID

APP = Path(sys.argv[1]).resolve()
SUITE = Path(__file__).resolve().parent
sys.path[:0] = [str(APP), str(SUITE)]
sys.argv[0] = str(APP)
import n_plan
import n_vm as vm
import test_review

Popen = subprocess.Popen
PIN = sha256(APP.read_bytes()).hexdigest()


@contextmanager
def refused(why):
    try:
        yield
    except (ValueError, FileExistsError) as exc:
        print("PASS refused", why, "-", exc)
    else:
        raise AssertionError("Did not reject " + why)


class Process:
    def __init__(self, world, command):
        self.world, self.args, self.returncode = world, command, None

    def communicate(self, input, timeout):
        assert 0 < timeout <= .5
        if self.world.stall:
            self.world.stall = False
            self.world.interrupt = True
            raise subprocess.TimeoutExpired(self.args, timeout)
        value = self.world.execute(self.args[1:], input)
        if self.args[1] == "launch" and self.world.partial:
            self.returncode = 75
            return b"", input  # test redaction if the CLI echoes the secret
        self.returncode = 0
        return value.encode(), b""

    def kill(self):
        self.returncode = -9
        self.world.killed.append(self.args[1])

    def poll(self):
        return self.returncode


class Simulator:
    def __init__(self, job):
        def example(name):
            return json.loads((SUITE / "examples" / (name + ".json")).read_bytes())
        request = dict(example("graduation"), job_root=str(job))
        self.job = job
        self.plan = n_plan.offline(request, example("inventory"), PIN)
        n_plan.validate(self.plan)
        self.vms, self.changes, self.killed = {}, [], []
        self.partial = self.stall = self.interrupt = self.connected = self.corrupt = False
        self.archive = b"snapshot"

    def guard(self):
        if self.interrupt:
            raise ValueError("test interruption")
        return 300

    def lab(self, i=0):
        return vm.Lab(self.job, self.plan, self.plan["slots"][i], self.guard)

    def spawn(self, args, **kwargs):
        if args[0] == sys.executable:
            assert args[1:4] == ("-IB", "-c", vm.REVIEW)
            return Popen(args, **kwargs)
        assert args[0] == "multipass" and "--all" not in args and args[1] != "purge"
        return Process(self, args)

    def execute(self, command, payload):
        op, *args = command
        if op == "list":
            return json.dumps({"list": [dict(name=k, state=v["state"]) for k, v in self.vms.items()]})
        if op == "help":
            assert args == ["delete"]
            return "--purge --force"
        if op == "launch":
            name = args[2]
            assert args == ["24.04", "--name", name, "--cpus", "2", "--memory", "4G",
                            "--disk", "24G", "--cloud-init", "-", "--timeout", "600"]
            secret = re.search(b"content: '([^']+)'", payload).group(1)
            assert secret not in str(command).encode() and name not in self.vms
            record = json.loads((self.job / ".private" / (name + ".json")).read_bytes())
            assert record["owner_sha256"] == sha256(secret).hexdigest()
            self.vms[name] = dict(state="Running", boot=str(UUID(int=int(name[-2:]), version=4)),
                                  secret=secret, mounts={})
            self.changes.append(("launch", name))
            return ""
        if op == "transfer":
            source, target = args
            if source.startswith("snn-"):
                assert not Path(target).exists()
                Path(target).write_bytes(self.archive + (b"!" if self.corrupt else b""))
            else:
                with tarfile.open(source, "r:gz") as kit:
                    assert kit.getmember("subnettwo-lab/src/app.py").mode == 0o644
                    assert kit.getmember("subnettwo-lab/gate.py").mode == 0o600
                    config = json.loads(kit.extractfile("subnettwo-lab/identity.json").read())
                    assert target == config["vm_name"] + ":subnettwo-lab.tar.gz"
            return ""
        name = args[-1] if op == "delete" else args[0]
        guest = self.vms[name]
        if op == "info":
            return json.dumps({"info": {name: {"state": guest["state"], "mounts": guest["mounts"]}}})
        if op == "stop":
            assert args == [name] and guest["state"] == "Running"
            guest["state"] = "Stopped"
            self.changes.append(("stop", name))
            return ""
        if op == "delete":
            assert args == ["--purge", "--force", name] and guest["state"] == "Stopped"
            del self.vms[name]
            self.changes.append(("delete", name))
            return ""
        assert op == "exec" and args[1] == "--" and guest["state"] == "Running"
        cmd = args[2:]
        if vm.MARKER in cmd[-1]:
            return sha256(guest["secret"]).hexdigest() + "  " + vm.MARKER + "\n" + guest["boot"] + "\n"
        if cmd[0] == "sha256sum":
            return sha256(self.archive).hexdigest() + "  " + cmd[1]
        if cmd[0] == "tar" or cmd[-1] == vm.SALVAGE:
            return ""
        if cmd == ["cat", "/tmp/diag-progress"]:
            return "\n".join(vm.CASES)
        if "gate.py" in cmd:
            mode, gate, *rest = cmd[cmd.index("gate.py")+1:]
            if mode == "compose":
                return "/tmp/held/docker-compose.yml"
            return json.dumps(dict(slot=name[-2:], gate=gate, boot_id=guest["boot"], status=200,
                                   body=vm.live.ITEMS, **({"action_id": rest[0]} if rest else {})))
        if "curl" in cmd:
            return json.dumps(vm.live.ITEMS) + "\n200"
        assert cmd[-3] == vm.live.CROSS_PROBE
        return json.dumps([dict(connected=self.connected, error="denied", target=[addr, port])
                           for addr, port in zip(cmd[-2:], (8080, 5432))])


@contextmanager
def simulation():
    with tempfile.TemporaryDirectory() as temp:
        world = Simulator(Path(temp).resolve())
        with patch.object(subprocess, "Popen", world.spawn):
            yield world


def negative():
    with simulation() as world:
        lab = world.lab()
        world.vms[lab.name] = {"state": "Running"}
        with refused("pre-existing VM"):
            lab.launch()
        with refused("pre-existing VM removal"):
            lab.remove()
        assert not world.changes and not lab.record.exists()

    for key, value in (("secret", b"different"), ("mounts", {"home": "/home"}),
                       ("boot", str(UUID(int=99, version=4))), ("state", "Stopped")):
        with simulation() as world:
            lab = world.lab()
            lab.launch()
            world.vms[lab.name][key] = value
            recovered = world.lab()
            assert recovered.inspect()["state"] == "unknown"
            with refused("changed " + key):
                recovered.remove()
            assert world.changes == [("launch", lab.name)]

    with simulation() as world:
        lab = world.lab()
        lab.launch()
        world.stall = True
        with refused("interrupted inspection"):
            lab.inspect()
        assert world.killed == ["list"]
        world.interrupt = False
        assert lab.remove()["state"] == "absent"

    with simulation() as world:
        lab = world.lab()
        lab.launch()
        lab.record.unlink()
        lab.record.symlink_to(lab.boot_record)
        with refused("linked ownership record"):
            world.lab().remove()
        assert world.changes == [("launch", lab.name)]


def partial():
    with simulation() as world:
        lab = world.lab()
        world.partial = True
        with refused("launch timeout"):
            lab.launch()
        lab.cancel()
        secret = world.vms[lab.name]["secret"]
        assert all(secret not in p.read_bytes() for p in world.job.rglob("*") if p.is_file())
        recovered = world.lab()
        with patch.object(recovered, "_state", side_effect=[None, "Running"]), patch.object(vm.time, "sleep"):
            assert recovered.inspect()["state"] == "owned"  # late daemon registration
        assert recovered.export(partial=True)["partial"]
        assert (lab.output / "partial.tar.gz").read_bytes() == world.archive
        assert recovered.remove()["state"] == "absent"
        with patch.object(vm.time, "sleep"):
            assert world.lab().remove()["state"] == "absent"
        assert world.changes == [(op, lab.name) for op in ("launch", "stop", "delete")]
        print("PASS partial launch ownership, secret redaction, salvage and idempotent scoped removal")


def exercise():
    with simulation() as world:
        first, peer = world.lab(), world.lab(1)
        for lab in (first, peer):
            assert lab.launch() == lab.inspect()["boot_id"]
            lab.start()
            assert lab.sample("01")["status"] == 200
        assert first.isolate(peer)["peer"] == peer.slot
        world.connected = True
        with refused("unexpected peer connection"):
            first.isolate(peer)
        assert first.release("01", "h000005")["action_id"] == "h000005"
        assert first.sample("12")["slot"] == first.slot
        assert first.release("12", "h000006")["action_id"] == "h000006"
        first.process.returncode = 0
        assert first.sample("done")["completed"] == 12
        world.corrupt = True
        with refused("changed transfer"):
            first.export()
        assert not (first.output / "evidence.tar.gz").exists()
        world.corrupt = False
        with tempfile.TemporaryDirectory() as t:
            path = Path(t).resolve()
            test_review.make(path, first.config, "graduation", dict(boots={}, gates={}))
            world.archive = (path / first.config["evidence_path"] / "evidence.tar.gz").read_bytes()
        assert first.export() == dict(archive_sha256=sha256(world.archive).hexdigest(),
                                      boot_id=first.boot, cases=12, score=12)
        assert first.remove()["state"] == "absent"
        assert peer.inspect()["state"] == "owned"
        peer.cancel()
        peer.cancel()
        assert world.killed == ["exec"]
        assert peer.remove()["state"] == "absent"
        print("PASS rendered kit, simulated controller, isolation, supervised 12-case replay, peer continuity")


if __name__ == "__main__":
    os.umask(0o077)
    negative()
    partial()
    exercise()
