"""Run two fresh diagnostic workloads concurrently, then review the exported evidence offline."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from zipfile import ZipFile

from build_info import SOURCE_COMMIT
import diag_guest
import diag_review
import inventory_access
import live_overlap as live
from live_overlap import dump, timestamp
import paired_preflight as paired
import preflight
from vm import digest, instances, mp, require, verify_guest

RETURN = "SubNetTwo-Diagnostics-Return.tar.gz"
LAB_IDS = ["two-a", "two-b"]
CASES = [f"case-{n:02d}" for n in range(1, 13)]
BOOT = "/proc/sys/kernel/random/boot_id"
REMOTE = "subnetzero-guest-evidence.tar.gz"


def accepted_configs(path, expected, job):
    rows, host = live.accepted_configs(path, expected, job)
    require([r["effective"]["lab_id"] for r in rows] == LAB_IDS, "Unexpected diagnostic pair")
    for row in rows:
        config = row["effective"]
        target = job / config["lab_id"]
        require(target.resolve() == target, "Unexpected evidence path")
        config["evidence_path"] = str(target)
        row["configuration_sha256"] = paired.digest(config)
    return rows, host


def stage_lab(tree, config):
    with ZipFile(Path(sys.argv[0]).resolve()) as package:
        for name in package.namelist():
            if name.startswith("lab/") and not name.endswith("/"):
                target = tree / name.removeprefix("lab/")
                require(target.resolve().is_relative_to(tree), "Unexpected lab path")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(package.read(name))
    diag_guest.render(tree, config)


def boot_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Lab(live.Lab):
    process = None

    def start(self):
        self.output.mkdir(mode=0o700)
        tree = self.work / (self.name + "-lab")
        tree.mkdir(mode=0o700)
        stage_lab(tree, self.config)
        archive = self.work / (self.name + ".tar.gz")
        with tarfile.open(archive, "x:gz") as tar:
            tar.add(tree, arcname="subnettwo-lab")
        cloud = self.work / (self.name + ".yaml")
        cloud.write_text(f"#cloud-config\nwrite_files:\n  - path: {live.MARKER}\n"
                         f"    permissions: '0444'\n    content: {self.owner}\n")
        resources = self.config["resources"]
        require(self.name not in instances(None), f"VM appeared before launch: {self.name}")
        self.attempted = True
        mp("launch", "24.04", "--name", self.name, "--cpus", str(resources["cpu"]),
           "--memory", f'{resources["memory_bytes"] // preflight.GIB}G',
           "--disk", f'{resources["disk_bytes"] // preflight.GIB}G',
           "--cloud-init", str(cloud), "--timeout", "600", limit=660, log=self.output / "multipass.log")
        self.assert_owner()
        self.created = True
        self.boot = self.guest("cat", BOOT).strip()
        require(self.boot and not json.loads(mp("info", self.name, "--format", "json"))["info"][self.name].get("mounts"),
                f"Expected an isolated guest for {self.name}")
        mp("transfer", str(archive), f"{self.name}:subnettwo-lab.tar.gz", limit=120, log=self.output / "multipass.log")
        self.guest("tar", "--same-permissions", "-xf", "subnettwo-lab.tar.gz")

    def begin(self):
        self.assert_owner()
        command = """cd "$HOME/subnettwo-lab"
for marker in /tmp/diag-{ready,mid,progress,go,resume,pid}; do [[ ! -e $marker ]]; done
echo "$$" >/tmp/diag-pid
exec bash ./guest.sh diagnostic"""
        # One persistent exec per guest. Short, independent execs observe the two
        # barriers. Their deadlines never apply to the workload itself.
        with (self.output / "diagnostic.log").open("x") as log:
            self.process = subprocess.Popen(("multipass", "exec", self.name, "--", "bash", "-ec", command),
                                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)

    def running(self):
        rc = self.process.poll()
        require(rc is None, f"{self.name} exited before release (status {rc})")

    def reached(self, marker):
        self.running()
        return self.guest("bash", "-ec", f'if [[ -s /tmp/diag-{marker} ]]; then echo ready; fi').strip() == "ready"

    def record(self, report, event, count, release=None):
        self.assert_owner()
        script = ""
        if event != "complete":
            self.running()
            marker, gate = ("ready", "go") if count == 1 else ("mid", "resume")
            script = f"""kill -0 "$(cat /tmp/diag-pid)"
[[ $(cat /tmp/diag-{marker}) == {CASES[count - 1]} && ! -e /tmp/diag-{gate} ]]
"""
        script += f"cat {BOOT}\nstat -c %y /tmp/diag-progress\ncat /tmp/diag-progress"
        boot, modified, *progress = self.shell(script).splitlines()
        require(boot == self.boot, f"{self.name} rebooted at {event}")
        require(progress == CASES[:count], f"Unexpected progress in {self.name} at {event}: {progress}")
        if release:
            self.running()
            self.shell(f"touch /tmp/diag-{release}")
        report["observations"].append({
            "lab_id": self.config["lab_id"], "event": event, "at": timestamp(),
            "boot_sha256": boot_hash(boot), "progress": progress, "progress_mtime": modified,
            "exit_code": self.process.returncode,
        })

    def export(self):
        self.assert_owner()
        expected = self.guest("sha256sum", REMOTE).split()[0]
        archive = self.output / "evidence.tar.gz"
        mp("transfer", f"{self.name}:{REMOTE}", str(archive), limit=180, log=self.output / "multipass.log")
        require(digest(archive) == expected, f"Guest archive transfer differs for {self.name}")
        return archive

    def finish(self, report, peer=None):
        deadline = time.monotonic() + 2400
        while self.process.poll() is None:
            if peer is not None:
                peer.running()
            require(time.monotonic() < deadline, f"Timed out waiting for {self.name} to finish")
            time.sleep(2)
        require(self.process.returncode == 0, f"{self.name} exited with status {self.process.returncode}")
        self.record(report, "complete", 12)
        archive = self.export()
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            output = verify_guest(archive, Path(temp))
            result = json.loads((output / "diagnostic/result.json").read_text())
            require((output / "guest-exit-code").read_text().strip() == "0" and
                    (output / "result.txt").read_text().strip() == "GUEST DIAGNOSTIC PASS" and
                    "PASS: guest lab containers, networks and bridges removed" in (output / "teardown.log").read_text() and
                    json.loads((output / "identity.json").read_text()) == self.config and
                    (output / "diag-progress").read_text().splitlines() == CASES and
                    result["score"] == result["cases"] == 12,
                    f"Missing complete guest diagnostic or teardown proof for {self.name}")
        report["guest_archive_sha256"][self.config["lab_id"]] = digest(archive)

    def close_exec(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=15)
        elif not (self.output / "evidence.tar.gz").exists() and not self.cleaned:
            # Preserve completed failed guest evidence before scoped deletion.
            self.export()


def wait_for(labs, marker, seconds, other=None):
    deadline = time.monotonic() + seconds
    while True:
        if other is not None:
            require(other.process.poll() in (None, 0), f"{other.name} failed before {marker}")
        if all([lab.reached(marker) for lab in labs]):
            return
        require(time.monotonic() < deadline, f"Timed out waiting for {marker}")
        time.sleep(3)


def phase(report, label):
    report["phase"] = label
    print(timestamp(), label, flush=True)


def run_pair(rows, host, job, report):
    configs = [row["effective"] for row in rows]
    phase(report, "locked preflight")
    with live.operator_lock(), tempfile.TemporaryDirectory(dir=job) as temp:
        before = preflight.collect(None, job, ranges=(), check_resources=False)
        report["host"] = before["host"]
        required = {key: sum(c["resources"][key] for c in configs) for key in paired.RESOURCES}
        errors = paired.pair_errors(configs, job / "status.json") + paired.host_errors(configs, before, required)
        fields = ("os", "kernel", "architecture", "versions", "virtualisation", "driver", "resources")
        report["preflight"] = {**{key: before.get(key) for key in fields}, "at": timestamp(),
                               "combined_required": required, "errors": errors}
        require(before["host"] == host, "Current hostname differs from accepted preflight")
        require(not errors, "Preflight blocked: " + " | ".join(errors))
        a, b = labs = tuple(Lab(row, Path(temp)) for row in rows)
        baseline = live.host_signature(before)
        old_states = {r["name"]: r["state"] for r in before["raw"]["instances"]["list"]}
        with_both = {**baseline, "instances": sorted(baseline["instances"] + [a.name, b.name])}
        both_running = {**old_states, a.name: "Running", b.name: "Running"}
        report.update(configs=rows, baseline_inventory=baseline, baseline_vm_states=old_states,
                      observations=[], guest_archive_sha256={})
        try:
            for lab in labs:
                phase(report, "start " + lab.name)
                lab.start()
            require(a.boot != b.boot, "Expected distinct guest boots")
            report["guest_boot_sha256"] = {lab.name: boot_hash(lab.boot) for lab in labs}
            live.observe(with_both, report, "both_running", both_running)
            phase(report, "start diagnostics")
            for lab in labs:
                lab.begin()
            wait_for(labs, "ready", 1800)
            for lab in labs:
                lab.record(report, "ready", 1)
            report["negative_controls"] = live.negative_controls(configs, job / "status.json")
            live.observe(with_both, report, "after_controls", both_running)
            phase(report, "release both first cases")
            for lab in labs:
                lab.record(report, "go", 1, release="go")
            wait_for([b], "mid", 2400, other=a)
            b.record(report, "mid", 6)
            phase(report, "verify A while B holds case-06")
            a.finish(report, peer=b)
            phase(report, "remove A")
            b.record(report, "before_a_removal", 6)
            a.cleanup()
            require(a.cleaned, "A was not removed by this run")
            with_b = {**baseline, "instances": sorted(baseline["instances"] + [b.name])}
            live.observe(with_b, report, "after_a_removal", {**old_states, b.name: "Running"})
            b.record(report, "after_a_removal", 6)
            phase(report, "resume B")
            b.record(report, "resume", 6, release="resume")
            b.finish(report)
            phase(report, "remove B")
            b.cleanup()
        finally:
            for lab in (b, a):
                try:
                    lab.close_exec()
                except (Exception, KeyboardInterrupt) as exc:
                    report["errors"].append(f"Close or export {lab.name}: {exc}")
                try:
                    lab.cleanup()
                except (Exception, KeyboardInterrupt) as exc:
                    report["errors"].append(f"Cleanup {lab.name}: {exc}")
            report["owned_resources"] = {lab.name: {"created": lab.created, "removed": lab.cleaned} for lab in labs}
            try:
                live.observe(baseline, report, "restored", old_states)
            except (Exception, KeyboardInterrupt) as exc:
                report["errors"].append(f"Final inventory: {exc}")
        require(all(lab.created and lab.cleaned for lab in labs), "Expected scoped removal of both owned guests")


def review(job, report):
    """Replay the recorded host checks and the independently exported guest evidence."""
    require(report["source_commit"] == SOURCE_COMMIT and report["package_sha256"] == digest(Path(sys.argv[0])),
            "Diagnostic package differs")
    require(report["accepted_preflight_sha256"] == live.PREFLIGHT_SHA256 and
            report["accepted_preflight_source"] == live.PREFLIGHT_SOURCE and report["host"] == report["accepted_host"],
            "Preflight identity differs")
    configs = [row["effective"] for row in report["configs"]]
    require([c["lab_id"] for c in configs] == LAB_IDS, "Unexpected diagnostic pair")
    require(not report["preflight"]["errors"] and report["preflight"]["combined_required"] ==
            {key: sum(c["resources"][key] for c in configs) for key in paired.RESOURCES},
            "Invalid combined preflight")
    controls = report["negative_controls"]
    require(any("vm_name" in error for error in controls["duplicate"]) and
            any("overlaps" in error for error in controls["overlap"]), "Missing allocation controls")
    for row in report["configs"]:
        config = row["effective"]
        parent = dict(config, evidence_path=row["parent_evidence_path"])
        require(row["configuration_sha256"] == paired.digest(config) and
                row["parent_configuration_sha256"] == paired.digest(parent) and
                row["changed_fields"] == ["evidence_path"], "Diagnostic configuration differs")
        lab = config["lab_id"]
        require(digest(job / lab / "evidence.tar.gz") == report["guest_archive_sha256"][lab],
                f"Export changed for {lab}")
    a, b = (c["vm_name"] for c in configs)
    boots = report["guest_boot_sha256"]
    require(boots[a] != boots[b], "Expected distinct guest boots")
    baseline = report["baseline_inventory"]
    for key, extra in (("both_running", [a, b]), ("after_controls", [a, b]),
                       ("after_a_removal", [b]), ("restored", [])):
        observed = report[key]
        require(not observed["errors"] and observed["instances"] == sorted(baseline["instances"] + extra) and
                observed["networks"] == baseline["networks"] and observed["docker"] == baseline["docker"] and
                observed["vm_states"] == {**report["baseline_vm_states"], **dict.fromkeys(extra, "Running")},
                f"Inventory differs at {key}")
    require(report["owned_resources"] == {n: {"created": True, "removed": True} for n in (a, b)},
            "Incomplete teardown")
    events = ((0, "ready", 1), (1, "ready", 1), (0, "go", 1), (1, "go", 1), (1, "mid", 6),
              (0, "complete", 12), (1, "before_a_removal", 6), (1, "after_a_removal", 6),
              (1, "resume", 6), (1, "complete", 12))
    last = datetime.fromisoformat(report["both_running"]["at"])
    modified = {}
    for row, (index, event, count) in zip(report["observations"], events, strict=True):
        now = datetime.fromisoformat(row["at"])
        mtime = datetime.fromisoformat(row["progress_mtime"])
        require(mtime == modified.setdefault((index, count), mtime), f"Progress changed during {event}")
        require(row["lab_id"] == LAB_IDS[index] and row["event"] == event and row["progress"] == CASES[:count] and
                row["boot_sha256"] == boots[(a, b)[index]] and now >= last and
                row["exit_code"] == (0 if event == "complete" else None), f"Invalid overlap evidence for {event}")
        if event == "after_a_removal":
            require(last <= datetime.fromisoformat(report["after_a_removal"]["at"]) <= now,
                    "A removal not observed inside B case-06")
        last = now
    require(last <= datetime.fromisoformat(report["restored"]["at"]), "Final inventory precedes completion")
    return diag_review.check(job, configs)


def seal(job, report):
    report["finished_utc"] = timestamp()
    status = job / "status.pending"
    dump(status, report)
    package = job / RETURN
    pending = package.with_suffix(".partial")
    with tarfile.open(pending, "x:gz") as tar:
        tar.add(status, arcname="status.json")
        tar.add(job / "runner.log", arcname="runner.log")
        for lab_id in LAB_IDS:
            for name in ("evidence.tar.gz", "multipass.log", "diagnostic.log"):
                path = job / lab_id / name
                if path.is_file() and not path.is_symlink() and not path.parent.is_symlink():
                    tar.add(path, arcname=f"{lab_id}/{name}")
    pending.rename(package)
    package.with_suffix(".gz.sha256").write_text(f"{digest(package)}  {package.name}\n")
    status.replace(job / "status.json")


def new_report():
    return {**live.new_report(), "scope": "same-host concurrent fresh diagnostics",
            "package_sha256": digest(Path(sys.argv[0]))}


def worker(job, receipt, expected):
    report = new_report()
    try:
        rows, host = accepted_configs(receipt, expected, job)
        report.update(accepted_preflight_sha256=expected, accepted_preflight_source=live.PREFLIGHT_SOURCE,
                      accepted_host=host)
        run_pair(rows, host, job, report)
        require(not report["errors"], "Cleanup or inventory errors occurred")
        phase(report, "review exported evidence")
        report["review"] = review(job, report)
        report["result"] = "PASS"
    except (Exception, KeyboardInterrupt) as exc:
        report["errors"].append(f"{report['phase']}: {exc or 'interrupted'}")
    report["state"] = "FINISHED"
    seal(job, report)
    return 0 if report["result"] == "PASS" else 1


def start(job, receipt, expected):
    accepted_configs(receipt, expected, job)
    job.mkdir(mode=0o700, exist_ok=False)
    dump(job / "status.json", new_report())
    channel = None
    result = 0
    with (job / "runner.log").open("x") as log:
        try:
            channel = inventory_access.start_channel(log)
            env = os.environ.copy()
            env.pop(inventory_access.READ, None)
            env.pop(inventory_access.WRITE, None)
            fds = ()
            if channel is not None:
                fds = (channel.stdout.fileno(), channel.stdin.fileno())
                env.update({inventory_access.READ: str(fds[0]), inventory_access.WRITE: str(fds[1])})
            process = subprocess.Popen([sys.executable, "-IB", sys.argv[0], "_worker", str(receipt), expected, str(job)],
                                       pass_fds=fds, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT)
            print(f"Background PID {process.pid}")
        except (Exception, KeyboardInterrupt) as exc:
            report = new_report()
            report["state"] = "FINISHED"
            report["errors"].append(f"Startup stopped: {exc or 'interrupted'}")
            seal(job, report)
            result = 1
        finally:
            if channel is not None:
                channel.stdin.close()
                channel.stdout.close()
    print(f"Log: {job / 'runner.log'}\nStatus: {job / 'status.json'}\nReturn: {job / RETURN}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for name in ("start", "_worker"):
        command = commands.add_parser(name)
        command.add_argument("receipt", type=Path)
        command.add_argument("receipt_sha256")
        command.add_argument("job", type=Path)
    commands.add_parser("review").add_argument("job", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    job = args.job.resolve()
    if args.operation == "review":
        report = json.loads((job / "status.json").read_bytes())
        require(report["state"] == "FINISHED" and report["result"] == "PASS" and not report["errors"],
                "Expected a finished diagnostic PASS")
        findings = review(job, report)
        require(findings == report["review"], "Offline findings differ from the recorded review")
        print(json.dumps(findings, indent=2, sort_keys=True))
        return 0
    require(os.geteuid() != 0, "Run as the ordinary operator")
    require(job.is_relative_to(Path.home().resolve()), "Job path must be under the operator home")
    receipt = args.receipt.resolve()
    if args.operation == "_worker":
        def stop_on_term(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop_on_term)
        return worker(job, receipt, args.receipt_sha256)
    return start(job, receipt, args.receipt_sha256)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
