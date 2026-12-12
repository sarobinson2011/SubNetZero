"""Offline checks. Run with the built retry PYZ and accepted JSON receipt as arguments."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch
from zipfile import ZipFile

KIT, RECEIPT = map(lambda value: Path(value).resolve(), sys.argv[1:])
sys.path.insert(0, str(KIT))
live = types.ModuleType("live")
with ZipFile(KIT) as package:
    exec(compile(package.read("__main__.py"), str(KIT), "exec"), live.__dict__)
PARENT = json.loads(RECEIPT.read_bytes())
ACCEPTED = hashlib.sha256(RECEIPT.read_bytes()).hexdigest()


class RetryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        self.root = Path(temporary.name).resolve()
        self.job = self.root / "retry"
        self.job.mkdir()
        (self.job / "runner.log").touch()
        with patch.object(Path, "home", return_value=Path(PARENT["host"]["output_dir"]).parent):
            self.rows, self.host = live.accepted_configs(RECEIPT, ACCEPTED, self.job)
        self.config = self.rows[0]["effective"]

    def test_path_only_derivation(self):
        for old, row in zip(PARENT["configs"], self.rows, strict=True):
            restored = dict(row["effective"], evidence_path=row["parent_evidence_path"])
            self.assertEqual(restored, old["effective"])
            self.assertEqual(row["parent_configuration_sha256"], old["configuration_sha256"])
            self.assertEqual(live.paired.digest(row["effective"]), row["configuration_sha256"])
            self.assertEqual(row["changed_fields"], ["evidence_path"])
            self.assertTrue(Path(row["effective"]["evidence_path"]).is_relative_to(self.job))
        with self.assertRaises(ValueError):
            live.accepted_configs(RECEIPT, "0" * 64, self.job)
        edited = self.root / "edited"
        edited.write_bytes(RECEIPT.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            live.accepted_configs(edited, live.digest(edited), self.job)
        with patch.object(Path, "home", return_value=Path(PARENT["host"]["output_dir"]).parent):
            with self.assertRaisesRegex(ValueError, "prior evidence"):
                live.accepted_configs(RECEIPT, ACCEPTED, Path(self.rows[0]["parent_evidence_path"]) / "retry")
            with self.assertRaises(FileExistsError):
                live.start(self.job, RECEIPT, ACCEPTED)

    def stage(self):
        lab = self.root / "lab"
        lab.mkdir()
        with patch.object(sys, "argv", [str(KIT)]):
            live.stage_lab(lab, self.config)
        return lab

    def test_private_staging_and_tar(self):
        lab = self.stage()
        archive = self.root / "stage.tar.gz"
        with tarfile.open(archive, "x:gz") as tar:
            tar.add(lab, arcname="subnettwo-lab")
        subprocess.run(["tar", "--same-permissions", "-xf", archive], cwd=self.root, check=True)
        guest = self.root / "subnettwo-lab"
        for base in (lab, guest):
            for path in [base, *base.rglob("*")]:
                mode = 0o700 if path.is_dir() else 0o600
                if str(path.relative_to(base)) in ("db/pg_hba.conf", "db/seed.sql", "src/app.py"):
                    mode = 0o644
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)
            subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=base, check=True)

    def failed_guest(self, broken=False):
        # Run the package's real checkpoint, diagnostic, teardown and sealing logic.
        # Stub the guest OS, provisioning, Docker interface and failed up command.
        lab = self.stage()
        guest = lab / "guest.sh"
        script = guest.read_text().replace(". /etc/os-release", "ID=ubuntu; VERSION_ID=24.04")
        start = script.index("{\n    sudo -n apt-get update")
        guest.write_text(script[:start] + script[script.index("\nassert_down\n", start):])
        (lab / "up.sh").write_text("echo 'database exited'; exit 1\n")
        (lab / "SHA256SUMS").write_text("".join(
            f"{live.digest(path)}  {path.relative_to(lab)}\n"
            for path in sorted(lab.rglob("*")) if path.is_file() and path.name != "SHA256SUMS"))
        fake = self.root / "bin"
        fake.mkdir()
        (fake / "ip").write_text("#!/bin/sh\nexit 1\n")
        (fake / "sudo").write_text(r"""#!/bin/bash
echo "$*" >>"$HOME/calls"
case "$*" in
  *'ps --all --format json')
    [[ -z "$BROKEN" ]] || exit 7
    echo '{"Name":"steve-vn-db-1","Service":"db","State":"exited","ExitCode":1,"Command":"never-export"}'
    echo '{"Service":"observer","State":"running"}' ;;
  *'ps --all --quiet db') printf '%064d\n' 1 ;;
  *'inspect --type container --format {{json .State}}'*)
    echo '{"Status":"exited","Error":"runtime error","ExitCode":1,"OOMKilled":false,"Health":{"Status":"unhealthy","Log":[{"Output":"password=never-export"}]}}' ;;
  *'logs --timestamps --tail 200'*)
    echo '2026-12-12T01:02:03Z FATAL: synthetic fixture' >&2
    echo 'vn-synthetic-never-export' ;;
  *'down -v --remove-orphans') touch "$HOME/down" ;;
  *'ps -aq --filter'*|*'network ls -q --filter'*) ;;
  *) exit 91 ;;
esac
""")
        for command in fake.iterdir():
            command.chmod(0o700)
        env = {"HOME": str(self.root), "PATH": f"{fake}:/usr/bin:/bin", "BROKEN": "1" if broken else ""}
        result = subprocess.run(["bash", "./guest.sh", "checkpoint"], env=env, cwd=lab,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((self.root / "down").exists(), result.stderr)
        calls = (self.root / "calls").read_text()
        self.assertLess(calls.index("logs --timestamps"), calls.index("down -v"))
        archive = self.root / "subnetzero-guest-evidence.tar.gz"
        output = live.verify_guest(archive, self.root / "verified")
        report = json.loads((output / "startup-diagnostics.json").read_text())
        self.assertEqual(bool(report["errors"]), broken)
        if not broken:
            self.assertEqual(report["compose_ps"][0]["State"], "exited")
        self.assertEqual(report["db_state"]["ExitCode"], 1)
        self.assertEqual(report["db_state"]["Health"]["Status"], "unhealthy")
        self.assertIn("FATAL: synthetic fixture", (output / "postgres.log").read_text())
        self.assertIn("PASS: guest lab", (output / "teardown.log").read_text())
        for path in output.iterdir():
            self.assertNotIn(b"never-export", path.read_bytes())
        return archive

    def test_failed_probe_preserves_logs_and_teardown(self):
        self.failed_guest(broken=True)

    def test_stopped_and_verified_before_delete(self):
        remote = self.failed_guest()
        events = []
        instance_name = self.config["vm_name"]
        active = {}
        owner = {}

        def command(*args, **kwargs):
            if args[0] == "launch":
                self.assertEqual(args[3], instance_name)
                cfg = Path(args[args.index("--cloud-init") + 1]).read_text()
                owner["value"] = cfg.split("content: ")[1].strip()
                active[instance_name] = "Running"
            elif args[0] == "info":
                return json.dumps({"info": {instance_name: {"mounts": {}}}})
            elif args[0] == "transfer":
                if args[1].endswith(":subnetzero-guest-evidence.tar.gz"):
                    self.assertIn(instance_name, active)
                    events.append("export")
                    shutil.copyfile(remote, args[2])
            elif args[0] == "exec":
                if args[-1] == live.MARKER:
                    self.assertIsNone(kwargs.get("log"))
                    return owner["value"]
                if args[-1] == "/proc/sys/kernel/random/boot_id":
                    return "fake-boot"
                if args[-1].endswith("guest.sh checkpoint"):
                    raise ValueError("fixture startup failure")
                if args[3] == "sha256sum":
                    return live.digest(remote) + "  " + remote.name
                if args[3] not in ("tar", "stat"):
                    raise AssertionError(args)
            else:
                raise AssertionError(args)
            return ""

        def remove(name, log):
            self.assertTrue((Path(self.config["evidence_path"]) / "guest-failure.tar.gz").exists())
            events.append("remove")
            del active[name]

        with patch.object(live, "mp", command), patch.object(live, "instances", lambda _: active), \
                patch.object(live, "remove_instance", remove), patch.object(live, "operator_lock", tempfile.TemporaryDirectory), \
                patch.object(live.preflight, "collect", return_value=PARENT["host"]), \
                patch.object(live.preflight, "inventory", return_value=PARENT["host"]), \
                patch.object(Path, "home", return_value=Path(PARENT["host"]["output_dir"]).parent), \
                patch.object(sys, "argv", [str(KIT)]):
            self.assertEqual(live.worker(self.job, RECEIPT, ACCEPTED), 1)
        report = json.loads((self.job / "status.json").read_text())
        self.assertEqual(report["result"], "STOPPED")
        self.assertEqual(report["errors"], ["start snt-two-a: fixture startup failure"])
        self.assertEqual(events, ["export", "remove"])
        self.assertTrue(report["startup_failure"]["archive_verified"])
        self.assertTrue(report["startup_failure"]["guest_teardown_verified"])
        self.assertTrue(report["owned_resources"][instance_name]["removed"])
        self.assertFalse(report["owned_resources"]["snt-two-b"]["created"])
        self.assertEqual(report["restored"]["instances"], [])
        package = self.job / "SubNetTwo-Live-Overlap-Return.tar.gz"
        self.assertEqual(live.digest(package), package.with_suffix(".gz.sha256").read_text().split()[0])
        with tarfile.open(package) as tar:
            data = tar.extractfile("two-a/guest-failure.tar.gz").read()
            self.assertEqual(hashlib.sha256(data).hexdigest(), report["startup_failure"]["guest_archive_sha256"])
            self.assertEqual(json.loads(tar.extractfile("status.json").read()), report)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
