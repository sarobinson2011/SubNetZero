"""Offline operator CLI integration tests. No processes, sockets or guests."""
from contextlib import chdir, redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

APP = Path(sys.argv[1]).resolve(strict=True)
EXAMPLES = Path(__file__).resolve().parent / "examples"
sys.path.insert(0, str(APP))
sys.argv[0] = str(APP)
import n_cli as cli
import n_host
import n_review


class Operator(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        enter = self.enterContext
        self.home = Path(enter(tempfile.TemporaryDirectory())).resolve()
        enter(chdir(self.home))
        enter(patch.object(tempfile, "tempdir", str(self.home)))
        enter(patch.dict(os.environ, HOME=str(self.home)))
        self.job = self.home / "job"
        self.status = self.job / "status.json"
        self.private = self.job / ".private"
        self.arc = self.job / cli.RETURN
        self.marker = self.job / (cli.RETURN + ".sha256")
        enter(patch.object(os, "geteuid", return_value=1000))
        enter(patch.object(cli.platform, "platform", return_value="fixture"))
        self.auth = enter(patch.object(cli.ia, "start_channel", return_value=None))
        self.spawn = enter(patch.object(subprocess, "Popen"))
        self.spawn.return_value.pid = 12345
        self.sleep = enter(patch.object(time, "sleep", side_effect=KeyboardInterrupt))
        self.collect = enter(patch.object(cli.n_plan, "collect", return_value=cli.read(EXAMPLES / "inventory.json")))
        self.run_host = enter(patch.object(n_host, "run", side_effect=self.exercise))
        self.recover = enter(patch.object(n_host, "recover", side_effect=self.exercise))
        self.verify = enter(patch.object(n_host, "verify"))
        enter(patch.object(n_review, "prepare"))
        self.check = enter(patch.object(n_review, "check", return_value={"controls": {"fixture": True}}))

    def command(self, *args, code=0):
        output = StringIO()
        with patch.object(sys, "argv", [str(APP), *map(str, args)]), redirect_stdout(output), redirect_stderr(output):
            self.assertEqual(cli.entry(), code, output.getvalue())
        return output.getvalue()

    def exercise(self, job, plan, emit):
        with self.assertRaises(BlockingIOError), cli.operator_lock():
            pass
        self.assertEqual(cli.local_plan(job), plan)
        emit("host.begin")
        emit("host.state", slot="01", state="running")
        status = cli.read(self.status)
        self.assertEqual(status["state"], "RUNNING")
        self.assertEqual(status["pid"], os.getpid())
        self.assertEqual(status["slots"], {"01": "running"})
        self.assertGreater(status["deadline_ns"], time.monotonic_ns())
        self.assertTrue(status["last_progress"])
        (self.private / "owners").write_text("private fixture")
        cli.save(job / "host.json", {"job_id": plan["job_id"]})

    def test_blocked_admission_and_changed_pins_never_launch(self):
        resources = self.collect.return_value["resources"]
        with patch.dict(resources, eligible_cpu=3):
            receipt = json.loads(self.command("start", self.home, code=2))
            self.assertEqual(receipt["result"], "BLOCKED")
            self.assertIn("cpu", receipt["admission"]["limiting_resources"])
        self.assertFalse(self.job.exists())
        path = self.home / "request.json"
        request = dict(cli.read(EXAMPLES / "graduation.json"), job_root=str(self.job))
        path.write_text('{"n":3,' + json.dumps(request)[1:])
        self.assertIn("duplicate field", self.command("plan", path, code=1))
        cli.save(path, request)
        self.command("plan", path)
        plan = cli.local_plan(self.job)
        for field in ("package_sha256", "source_commit", "plan_sha256"):
            with self.subTest(field=field):
                cli.save(self.job / "plan.json", {**plan, field: "0" * len(plan[field])})
                self.command("run", self.job, code=1)
        self.spawn.assert_not_called()
        self.run_host.assert_not_called()

    def test_detached_launch_and_watch(self):
        reader, writer = os.pipe()
        channel = self.auth.return_value = Mock(stdout=os.fdopen(reader, "rb"), stdin=os.fdopen(writer, "wb"))
        self.addCleanup(channel.stdout.close)
        self.addCleanup(channel.stdin.close)
        with patch.object(cli, "watch", return_value=0) as watch:
            self.command("start", self.home, "--watch")
            watch.assert_called_once_with(self.job)
        self.auth.assert_called_once()
        self.collect.assert_called_once_with(self.job)
        self.assertTrue(channel.stdout.closed and channel.stdin.closed)
        self.assertEqual(cli.ia.channel_fds(), ())
        plan = cli.local_plan(self.job)
        self.assertEqual((plan["request"]["mode"], plan["request"]["n"], plan["peak"]), ("graduation", 3, 2))
        self.spawn.assert_called_once()
        (args,), opts = self.spawn.call_args
        self.assertEqual(args, [sys.executable, "-IB", str(APP), "_worker", str(self.job)])
        self.assertEqual(opts["pass_fds"], (reader, writer))
        self.assertTrue(opts["start_new_session"])
        self.assertEqual((opts["stdin"], opts["stderr"]), (subprocess.DEVNULL, subprocess.STDOUT))
        self.assertEqual(Path(opts["stdout"].name), self.private / "runner.log")
        self.assertEqual((self.private / "pid").read_text().strip(), "12345")
        os.utime(self.status, (1, 1))
        original = Path.read_bytes
        def cmdline(path):
            if path == Path("/proc/12345/cmdline"):
                return b"\0".join(map(os.fsencode, args)) + b"\0"
            return original(path)
        with patch.object(Path, "read_bytes", cmdline):
            output = self.command("watch", self.job, code=1)
            self.assertIn("No new journal event", output)
            self.sleep.assert_called_once_with(60)
            args = [*args[:-1], str(self.home / "another-job")]
            self.assertIn("Worker exited", self.command("watch", self.job, code=1))
        self.marker.touch()
        with patch.object(Path, "read_bytes", side_effect=FileNotFoundError):
            self.assertIn("Worker exited", self.command("watch", self.job, code=1))
        self.sleep.assert_called_once()
        self.spawn.assert_called_once()
        self.spawn.return_value.terminate.assert_not_called()
        self.spawn.return_value.kill.assert_not_called()

    def test_plan_run_status_replay(self):
        request = dict(cli.read(EXAMPLES / "graduation.json"), job_root=str(self.job))
        path = self.home / "input.json"
        cli.save(path, request)
        saved = json.loads(self.command("plan", path, "--inventory", EXAMPLES / "inventory.json"))
        self.assertFalse(self.job.exists())
        self.collect.assert_not_called()
        self.auth.assert_not_called()
        self.command("plan", path)
        self.assertEqual(cli.local_plan(self.job)["allocation_sha256"], saved["allocation_sha256"])
        self.command("recover", self.job, code=1)
        self.command("run", self.job)
        self.command("_worker", self.job)
        self.assertEqual(cli.read(self.status)["result"], "PASS")
        self.assertTrue(all(not p.stat().st_mode & 0o077 for p in self.job.rglob("*")))
        snapshot = self.status.stat()
        self.assertEqual(json.loads(self.command("status", self.job)), cli.read(self.status))
        self.assertEqual(self.status.stat().st_mtime_ns, snapshot.st_mtime_ns)
        self.command("recover", self.job, code=1)
        self.command("run", self.job, code=1)
        self.recover.assert_not_called()
        self.spawn.assert_called_once()
        sha = cli.digest(self.arc)
        self.assertEqual(self.marker.read_text(), sha + "  " + cli.RETURN + "\n")
        self.assertIn(sha, self.command("watch", self.job))
        self.marker.write_text("0" * 64)
        self.assertIn("checksum failure", self.command("watch", self.job, code=1))
        with tarfile.open(self.arc) as archive:
            self.assertFalse(any(n.startswith(".private") for n in archive.getnames()))
            index = json.load(archive.extractfile("index.json"))
            self.assertEqual(set(archive.getnames()), set(index["files"]) | {"index.json"})
            self.assertEqual(index["slots"], ["01", "02", "03"])
        # Move the return out of the original home. Review may only use the archive.
        copy = self.home / "copy.tar.gz"
        self.arc.rename(copy)
        shutil.rmtree(self.job)
        with patch.dict(os.environ, HOME=str(self.home / "elsewhere")):
            self.assertEqual(json.loads(self.command("review", copy, sha)), self.check.return_value)
            self.command("review-slot", copy, sha, "02")
            self.assertEqual(self.check.call_args.args[-1], "02")
            self.command("review-slot", copy, sha, "04", code=1)

    def test_interruption_and_matching_recovery(self):
        self.command("start", self.home)
        def interrupted(*args):
            self.exercise(*args)
            raise KeyboardInterrupt
        self.run_host.side_effect = interrupted
        self.command("_worker", self.job, code=1)
        self.assertEqual(cli.read(self.status)["result"], "FAIL")
        self.command("watch", self.job, code=1)
        original = cli.digest(self.arc)
        other = self.home / "other"
        shutil.copytree(self.job, other)
        self.command("recover", other, code=1)
        plan = cli.local_plan(self.job)
        ledger = cli.ledger(plan)
        ledger.write_text("0" * 64)
        self.command("recover", self.job, code=1)
        ledger.write_text(plan["plan_sha256"])
        self.recover.assert_not_called()
        self.assertEqual(cli.digest(self.arc), original)
        self.command("recover", self.job)
        self.recover.assert_called_once()
        self.assertEqual(cli.read(self.status)["result"], "RECOVERED")
        self.assertEqual([r["seq"] for r in n_host.lines(self.job / "events.jsonl")], [1, 2, 3, 4])
        [prior] = self.private.glob("before-recovery-*")
        self.assertEqual(cli.digest(prior / cli.RETURN), original)
        self.assertNotEqual(cli.digest(self.arc), original)
        self.command("watch", self.job, code=1)
        self.check.assert_not_called()

    def test_corrupt_or_unsafe_return_stops_before_replay(self):
        self.command("start", self.home)
        self.command("_worker", self.job)
        self.check.reset_mock()
        self.verify.reset_mock()
        def refused(path, reason, pin=None):
            error = self.command("review", path, pin or cli.digest(path), code=1)
            self.assertIn(reason, error)
        refused(self.arc, "digest mismatch", "0" * 64)
        bad = self.home / "modified.tar.gz"
        bad.write_bytes(self.arc.read_bytes()[:-4])
        refused(bad, "truncated")
        bad.write_bytes(self.arc.read_bytes() * 2)
        refused(bad, "extra gzip")
        with tarfile.open(self.arc) as source:
            files = [(m.name, source.extractfile(m).read()) for m in source]
        def repack(entries, reason):
            with tarfile.open(bad, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
                for name, contents in entries:
                    member = tarfile.TarInfo(name)
                    if isinstance(contents, bytes):
                        member.size = len(contents)
                        archive.addfile(member, BytesIO(contents))
                    else:
                        member.type, member.linkname = contents
                        archive.addfile(member)
            refused(bad, reason)
        repack(files[:-1], "coverage")
        repack(files + [("extra", b"")], "coverage")
        repack(files + [files[0]], "invalid return member")
        repack([("renamed", files[-1][1])] + files[:-1], "coverage")
        repack([(n, b"changed" if n == "host.json" else d) for n, d in files], "changed return inventory")
        for name in ("../escape", str(self.home / "absolute"), "./alias", "name//alias", ".private/owners", cli.RETURN):
            with self.subTest(name=name):
                repack(files + [(name, b"")], "invalid return member")
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE):
            repack(files + [("link", (kind, "plan.json"))], "invalid return member")
        self.verify.assert_not_called()
        self.check.assert_not_called()


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
