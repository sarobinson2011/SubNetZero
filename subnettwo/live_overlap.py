"""Exercise two owned local labs, then remove A while B serves."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import secrets
import signal
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZipFile

from build_info import SOURCE_COMMIT
import inventory_access
import paired_preflight as paired
import preflight
from vm import digest, instances, mp, remove_instance, require, verify_guest

PREFLIGHT_SOURCE = "48be1a3d0aace121f5859fccd538d19c23567475"
PREFLIGHT_SHA256 = "8c6242eb9adb66742a4dd62ada0b41a5a34d44df22a09f91e15c427e39ba4a82"
CONTAINER_INPUTS = ("db/pg_hba.conf", "db/seed.sql", "src/app.py")
MARKER = "/etc/subnettwo-owner"
ITEMS = [{"id": 1, "label": "notebook"}, {"id": 2, "label": "pencil"}]
BASE_ADDRESSES = ("172.28.231.0/24", "172.28.231.10", "172.28.231.30",
                  "172.28.232.0/24", "172.28.232.10", "172.28.232.20", "172.28.232.30")
CROSS_PROBE = """import json, socket, sys
targets = ((sys.argv[1], 8080), (sys.argv[2], 5432))
observations = []
for target in targets:
    with socket.socket() as client:
        client.settimeout(2)
        try:
            client.connect(target)
        except OSError as exc:
            observations.append({"target": list(target), "connected": False, "error": str(exc)})
        else:
            observations.append({"target": list(target), "connected": True})
print(json.dumps(observations))
"""


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def addresses(config, key, *offsets):
    subnet = paired.IPv4Network(config[key])
    require(subnet.num_addresses >= 32, f"{key} needs space for the lab's fixed endpoint offsets")
    return (str(subnet.network_address + offset) for offset in offsets)


def render(data, config):
    dmz = config["dmz_cidr"]
    internal = config["backend_cidr"]
    dmz_web, observer = addresses(config, "dmz_cidr", 10, 30)
    web, database, backend_observer = addresses(config, "backend_cidr", 10, 20, 30)
    values = dict(zip(BASE_ADDRESSES, (dmz, dmz_web, observer, internal, web, database, backend_observer), strict=True))
    values.update({"steve-vn-dmz": config["network_names"]["dmz"],
                   "steve-vn-internal": config["network_names"]["backend"],
                   "steve-vn-{key}": "{network_name(key)}"})
    return re.sub("|".join(map(re.escape, values)), lambda match: values[match[0]], data)


def stage_lab(root, config):
    with ZipFile(Path(sys.argv[0]).resolve()) as package:
        for name in package.namelist():
            if not name.startswith("lab/"):
                continue
            rel = name.removeprefix("lab/")
            data = render(package.read(name).decode(), config)
            if rel == "isolation.py":
                names = {"dmz": config["network_names"]["dmz"], "internal": config["network_names"]["backend"]}
                data = data.replace('MODE = ', f'NETWORK_NAMES = {names!r}\n\n\ndef network_name(key):\n    return NETWORK_NAMES[key]\n\n\nMODE = ', 1)
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(data)
            # Private host umask otherwise makes these read-only mounts and COPY input
            # unreadable to non-owner services. Keep the containing lab directory private.
            if rel in CONTAINER_INPUTS:
                target.chmod(0o644)
    manifest = root / "SHA256SUMS"
    manifest.write_text("".join(f"{digest(path)}  {path.relative_to(root)}\n"
                                for path in sorted(root.rglob("*")) if path.is_file()))
    require(manifest.stat().st_size > 0, "Embedded lab files are missing")


@contextmanager
def operator_lock():
    folder = os.open(Path.home(), os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(folder)


class Lab:
    def __init__(self, row, work):
        self.config = row["effective"]
        self.config_digest = row["configuration_sha256"]
        self.name = self.config["vm_name"]
        self.owner = f"{self.name}/{self.config['run_id']}/{secrets.token_hex(24)}"
        self.output = Path(self.config["evidence_path"])
        self.work = work
        self.attempted = False
        self.created = False
        self.cleaned = False
        self.boot = None
        self.startup_failure = None

    def guest(self, *args, limit=60):
        return mp("exec", self.name, "--", *args, limit=limit, log=self.output / "multipass.log")

    def assert_owner(self):
        # Never write the ownership nonce to the returned Multipass transcript.
        marker = mp("exec", self.name, "--", "cat", MARKER)
        require(marker.strip() == self.owner, f"Ownership marker differs for {self.name}")

    def shell(self, script, limit=60):
        return self.guest("bash", "-ec", 'cd "$HOME/subnettwo-lab"\n' + script, limit=limit)

    def start(self):
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        require(self.name not in instances(None), f"VM appeared before launch: {self.name}")
        lab = self.work / (self.name + "-lab")
        lab.mkdir(mode=0o700)
        stage_lab(lab, self.config)
        config = self.work / (self.name + ".yaml")
        config.write_text(f"#cloud-config\nwrite_files:\n  - path: {MARKER}\n    permissions: '0444'\n    content: {self.owner}\n")
        resource = self.config["resources"]
        self.attempted = True
        mp("launch", "24.04", "--name", self.name, "--cpus", str(resource["cpu"]),
           "--memory", f'{resource["memory_bytes"] // preflight.GIB}G', "--disk", f'{resource["disk_bytes"] // preflight.GIB}G',
           "--cloud-init", str(config), "--timeout", "600", limit=660, log=self.output / "multipass.log")
        self.assert_owner()
        self.created = True
        self.boot = self.guest("cat", "/proc/sys/kernel/random/boot_id").strip()
        require(self.boot and not json.loads(mp("info", self.name, "--format", "json"))["info"][self.name].get("mounts"),
                f"Expected a fresh isolated guest for {self.name}")
        archive = self.work / (self.name + ".tar.gz")
        with tarfile.open(archive, "x:gz") as tar:
            tar.add(lab, arcname="subnettwo-lab")
        mp("transfer", str(archive), f"{self.name}:subnettwo-lab.tar.gz", limit=120, log=self.output / "multipass.log")
        self.guest("tar", "--same-permissions", "-xf", "subnettwo-lab.tar.gz")
        self.guest("stat", "-c", "%a %n", *("subnettwo-lab/" + rel for rel in CONTAINER_INPUTS))
        self.checkpoint()

    def checkpoint(self):
        try:
            self.shell("bash ./guest.sh checkpoint", limit=1800)
            self.shell("grep -Fx 'PASS: guest ready before stall' output/checkpoint.txt")
        except (Exception, KeyboardInterrupt):
            self.startup_failure = {"vm_name": self.name, "archive_verified": False}
            try:
                self.export_failure()
            except (Exception, KeyboardInterrupt) as exc:
                self.startup_failure["export_error"] = str(exc) or "interrupted"
            raise  # Export must never promote or mask the original startup failure.

    def export_failure(self):
        self.assert_owner()
        remote = "subnetzero-guest-evidence.tar.gz"
        expected = self.guest("sha256sum", remote).split()[0]
        archive = self.work / "guest-failure.tar.gz"
        mp("transfer", f"{self.name}:{remote}", str(archive), limit=120, log=self.output / "multipass.log")
        require(digest(archive) == expected, "Transferred guest failure archive differs")
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            output = verify_guest(archive, Path(temp))
            code = int((output / "guest-exit-code").read_text())
            require(code != 0, "Expected a failed guest checkpoint")
            teardown = output / "teardown.log"
            verified = teardown.is_file() and (
                "PASS: guest lab containers, networks and bridges removed" in teardown.read_text())
            archive.rename(self.output / archive.name)
            self.startup_failure.update(guest_archive_sha256=expected, archive_verified=True,
                                        guest_exit_code=code, guest_teardown_verified=verified,
                                        diagnostics_present=(output / "startup-diagnostics.json").is_file(),
                                        postgres_log_present=(output / "postgres.log").is_file())

    def request(self, label):
        (web,) = addresses(self.config, "dmz_cidr", 10)
        response = self.shell("sudo -n docker --host unix:///var/run/docker.sock compose "
                              "-p steve-vn -f docker-compose.yml --env-file /dev/null exec -T observer "
                              f"curl --noproxy '*' -fsS --max-time 8 http://{web}:8080/items")
        require(json.loads(response) == ITEMS, f"Wrong HTTP/PostgreSQL response for {self.name}")
        endpoint = f"{web}:8080"
        dump(self.output / (label + ".json"), {"at": timestamp(), "configuration_sha256": self.config_digest,
                                               "endpoint": endpoint, "body": ITEMS})

    def check_peer(self, peer):
        (web,) = addresses(peer.config, "dmz_cidr", 10)
        (database,) = addresses(peer.config, "backend_cidr", 20)
        code = shlex.quote(CROSS_PROBE)
        result = self.shell("sudo -n docker --host unix:///var/run/docker.sock compose "
                            "-p steve-vn -f docker-compose.yml --env-file /dev/null exec -T observer "
                            f"python3 -c {code} {web} {database}")
        rows = json.loads(result)
        require(len(rows) == 2 and all(row["connected"] is False for row in rows),
                f"{self.name} reached a service in {peer.name}")
        dump(self.output / "peer-denied.json", rows)

    def capture(self):
        self.shell("bash ./test.sh", limit=210)

    def stop_and_export(self):
        self.assert_owner()
        self.shell("bash ./guest.sh recover", limit=240)
        mp("transfer", f"{self.name}:subnetzero-guest-evidence.tar.gz", str(self.output / "guest-evidence.tar.gz"),
           limit=120, log=self.output / "multipass.log")
        self.cleanup()
        findings = review_guest(self.output / "guest-evidence.tar.gz", self.config)
        dump(self.output / "capture-review.json", findings)

    def cleanup(self):
        if self.attempted and not self.cleaned and self.name in instances(None):
            self.assert_owner()
            remove_instance(self.name, self.output / "multipass.log")
            self.cleaned = True


def review_guest(archive, config):
    with tempfile.TemporaryDirectory() as temp:
        output = verify_guest(archive, Path(temp))
        require((output / "guest-exit-code").read_text().strip() == "0" and
                "PASS: guest lab containers, networks and bridges removed" in (output / "teardown.log").read_text(),
                "Guest teardown was not verified")
        startup = (output / "startup.log").read_text()
        (web,) = addresses(config, "dmz_cidr", 10)
        (database,) = addresses(config, "backend_cidr", 20)
        for observation in ("PASS Observer HTTP -> web -> database",
                            "PASS DMZ-only control cannot reach the database port",
                            "PASS preflight: three stopped lab containers, no published ports or host routes",
                            f"PASS host cannot connect directly to {web}:8080",
                            f"PASS host cannot connect directly to {database}:5432"):
            require(observation in startup, f"Missing expected isolation observation: {observation}")
        [capture] = output.glob("run.*/capture.pcap")
        require(capture.stat().st_size > 24 and json.loads((capture.parent / "http.json").read_text()) == ITEMS,
                "Missing packet capture or expected HTTP response")
        packets = (capture.parent / "packets.txt").read_bytes()
        for payload in (b"GET /items HTTP/1.1", b"SELECT id, label FROM lab_items ORDER BY id"):
            require(payload in packets, "Capture did not show both synthetic requests")
        return {"capture_sha256": digest(capture), "guest_archive_sha256": digest(archive)}


def accepted_configs(path, expected, job):
    payload = path.read_bytes()
    require(hashlib.sha256(payload).hexdigest() == expected == PREFLIGHT_SHA256, "Accepted preflight digest differs")
    receipt = json.loads(payload)
    require(receipt["result"] == "PASS" and receipt["source_commit"] == PREFLIGHT_SOURCE,
            "Expected the approved paired preflight PASS")
    rows = receipt["configs"]
    require(len(rows) == 2, "Expected exactly two qualified configs")
    retry = []
    for row in rows:
        conf = row["effective"]
        require(paired.digest(conf) == row["configuration_sha256"], "Configuration digest differs")
        old = Path(conf["evidence_path"])
        require(old.is_relative_to(Path.home()), "Evidence path is outside operator home")
        require(not job.is_relative_to(old.parent.resolve()), "Keep the retry outside prior evidence")
        target = job / "live-evidence" / conf["run_id"]
        require(target.resolve() == target and target.is_relative_to(job), "Unexpected retry evidence path")
        effective = {**conf, "evidence_path": str(target)}
        changed = sorted(key for key in conf.keys() | effective.keys() if conf.get(key) != effective.get(key))
        require(changed == ["evidence_path"] and
                paired.digest({**effective, "evidence_path": str(old)}) == row["configuration_sha256"],
                "Retry changed approved configuration outside the evidence path")
        retry.append({"effective": effective, "configuration_sha256": paired.digest(effective),
                      "parent_configuration_sha256": row["configuration_sha256"],
                      "parent_evidence_path": str(old), "changed_fields": changed})
        for field in ("dmz_cidr", "backend_cidr"):
            tuple(addresses(conf, field, 30))
    return retry, receipt["host"]["host"]


def host_signature(snapshot):
    docker = {k: v["networks"] for k, v in snapshot["raw"].items() if k.endswith("/docker.sock")}
    return {"instances": snapshot["instances"], "networks": snapshot["networks"], "docker": docker}


def observe(expected, report, phase, expected_states=None):
    snapshot = preflight.inventory()
    signature = host_signature(snapshot)
    states = {row["name"]: row["state"] for row in snapshot["raw"]["instances"]["list"]}
    report[phase] = {**signature, "at": timestamp(), "errors": snapshot["errors"], "vm_states": states}
    require(not snapshot["errors"] and signature == expected, f"Unexpected host inventory at {phase}")
    if expected_states:
        require({name: states.get(name) for name in expected_states} == expected_states,
                f"Unexpected VM state at {phase}")


def negative_controls(configs, output):
    first, second = ({**config, "evidence_path": str(output.parent / f"control-{index}")}
                     for index, config in enumerate(configs))
    duplicate = paired.pair_errors((first, {**second, "lab_id": first["lab_id"], "vm_name": first["vm_name"]}), output)
    overlap = paired.pair_errors((first, {**second, "dmz_cidr": first["dmz_cidr"]}), output)
    require(any("vm_name" in error for error in duplicate) and any("overlaps" in error for error in overlap),
            "Paired allocation controls did not reject a duplicate name and overlapping range")
    return {"duplicate": duplicate, "overlap": overlap}


def run_pair(rows, host, job, report):
    configs = [row["effective"] for row in rows]
    report["phase"] = "locked preflight"
    with operator_lock(), tempfile.TemporaryDirectory(dir=job) as temp:
        before = preflight.collect(None, job, ranges=(), check_resources=False)
        errors = paired.pair_errors(configs, job / "status.json") + paired.host_errors(
            configs, before, {key: sum(c["resources"][key] for c in configs) for key in paired.RESOURCES})
        require(before["host"] == host, "Current hostname differs from accepted preflight")
        report["preflight"] = {"at": timestamp(), "resources": before.get("resources"), "errors": errors}
        require(not errors, "Preflight blocked: " + " | ".join(errors))
        baseline = host_signature(before)
        with_both = {**baseline, "instances": sorted(baseline["instances"] + [c["vm_name"] for c in configs])}
        work = Path(temp)
        a, b = (Lab(row, work) for row in rows)
        report["configs"] = rows
        try:
            for instance in (a, b):
                report["phase"] = f"start {instance.name}"
                print(report["phase"], flush=True)
                instance.start()
            report["phase"] = "overlap"
            report["baseline_inventory"] = baseline
            require(a.boot != b.boot, "Expected distinct live guest boots")
            report["guest_boot_sha256"] = {lab.name: hashlib.sha256(lab.boot.encode()).hexdigest() for lab in (a, b)}
            both_running = {lab.name: "Running" for lab in (a, b)}
            observe(with_both, report, "both_running", both_running)
            for instance, peer in ((a, b), (b, a)):
                instance.request("overlap")
                instance.check_peer(peer)
            report["negative_controls"] = negative_controls(configs, job / "status.json")
            observe(with_both, report, "after_controls", both_running)
            report["phase"] = "overlap captures"
            a.capture()
            b.capture()
            report["phase"] = "remove A while B serves"
            a.stop_and_export()
            with_b = {**baseline, "instances": sorted(baseline["instances"] + [b.name])}
            observe(with_b, report, "after_a_removal", {b.name: "Running"})
            b.assert_owner()
            require(b.guest("cat", "/proc/sys/kernel/random/boot_id").strip() == b.boot,
                    "B rebooted during A teardown")
            b.request("after-a-removal")
            report["phase"] = "remove B"
            b.stop_and_export()
        finally:
            for instance in (b, a):
                try:
                    instance.cleanup()
                except (Exception, KeyboardInterrupt) as exc:
                    report["errors"].append(f"Cleanup {instance.name}: {exc}")
            for instance in (a, b):
                if instance.startup_failure:
                    report["startup_failure"] = instance.startup_failure
            report["owned_resources"] = {lab.name: {"created":lab.created, "removed":lab.cleaned} for lab in (a, b)}
            try:
                observe(baseline, report, "restored")
            except (ValueError, KeyError, OSError) as exc:
                report["errors"].append(f"Final inventory: {exc}")
        require(all(lab.created and lab.cleaned for lab in (a, b)), "Expected scoped removal of both owned guests")


def seal(job, report):
    report["finished_utc"] = timestamp()
    pending_status = job / "status.pending"
    dump(pending_status, report)
    package = job / "SubNetTwo-Live-Overlap-Return.tar.gz"
    pending = package.with_suffix(".partial")
    with tarfile.open(pending, "x:gz") as tar:
        for file in ("status.json", "runner.log"):
            tar.add(pending_status if file == "status.json" else job / file, arcname=file)
        for row in report.get("configs", []):
            cfg = row["effective"]
            path = Path(cfg["evidence_path"])
            if path.is_dir():
                for file in sorted(path.iterdir()):
                    if file.is_file() and not file.is_symlink():
                        tar.add(file, arcname=f"{cfg['lab_id']}/{file.name}")
    pending.rename(package)
    package.with_suffix(".gz.sha256").write_text(f"{digest(package)}  {package.name}\n")
    pending_status.replace(job / "status.json")


def new_report():
    return {"state": "RUNNING", "result": "STOPPED", "source_commit": SOURCE_COMMIT,
            "scope": "same-host overlap and ownership", "phase": "startup", "errors": [],
            "started_utc": timestamp()}


def worker(job, receipt, expected):
    report = new_report()
    try:
        rows, host = accepted_configs(receipt, expected, job)
        report["accepted_preflight_sha256"] = expected
        report["accepted_preflight_source"] = PREFLIGHT_SOURCE
        run_pair(rows, host, job, report)
        require(not report["errors"], "Cleanup or inventory errors occurred")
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
    print(f"Log: {job / 'runner.log'}\nStatus: {job / 'status.json'}\nReturn: {job / 'SubNetTwo-Live-Overlap-Return.tar.gz'}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("start", "_worker"))
    parser.add_argument("receipt", type=Path)
    parser.add_argument("receipt_sha256")
    parser.add_argument("job", type=Path)
    args = parser.parse_args()
    require(os.geteuid() != 0, "Run as the ordinary operator")
    os.umask(0o077)
    job, receipt = args.job.resolve(), args.receipt.resolve()
    require(job.is_relative_to(Path.home().resolve()), "Job path must be under the operator home")
    if args.operation == "_worker":
        def stop_on_term(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop_on_term)
        return worker(job, receipt, args.receipt_sha256)
    return start(job, receipt, args.receipt_sha256)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(str(error))
