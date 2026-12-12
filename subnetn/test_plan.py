"""Offline G1 tests. Usage: python3 -IB test_plan.py /absolute/path/SubNetN.pyz"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, sys.argv[1])
sys.argv[0] = sys.argv[1]
import n_plan as p

PIN = sha256(Path(sys.argv[0]).read_bytes()).hexdigest()
G = 2**30
results = {"package_sha256": PIN, "source_commit": p.SOURCE_COMMIT, "refusals": {},
           "admissions": {}, "allocations": {}}


def fixture(name):
    return json.loads((HERE / "examples" / (name + ".json")).read_text())


def refused(label, operation, *args):
    assert label not in results["refusals"]
    try:
        operation(*args)
    except ValueError as exc:
        assert str(exc)
        if isinstance(exc, p.Blocked):
            assert exc.receipt["result"] == "BLOCKED" and exc.receipt["reasons"]
        results["refusals"][label] = str(exc)
    else:
        raise AssertionError(f"Did not refuse {label}")


def plan(request=None, inv=None):
    return p.offline(request if request is not None else fixture("graduation"),
                     inv if inv is not None else fixture("inventory"), PIN)


def valid_counts():
    schema = json.loads((HERE / "schema.json").read_text())
    assert set(schema["required"]) == set(fixture("template")) and not schema["additionalProperties"]
    for n in range(2, 9):
        req = fixture(f"simultaneous-{n}")
        for key in ("pool", "cohort", "job_root"):
            assert re.fullmatch(schema["properties"][key]["pattern"], req[key])
        first = plan(req)
        second = plan({k: v for k, v in req.items() if k != "mode"})
        p.validate(first)
        p.validate(second)
        assert first["peak"] == n and len(first["slots"]) == n
        assert first["request"] == second["request"]
        assert first["job_id"] != second["job_id"] and first["plan_sha256"] != second["plan_sha256"]
        assert first["allocation_sha256"] == second["allocation_sha256"]
        assert [row["cidr"] for row in first["exclusions"]] == ["172.27.224.0/24"]
        networks = set()
        for i, row in enumerate(first["slots"]):
            run = f'demo{n}-{i+1:02d}'
            assert row["slot"] == f"{i+1:02d}" and row["evidence_path"] == f"slots/{i+1:02d}"
            assert row["lab_id"] == "n-" + run and row["run_id"] == run
            assert row["vm_name"] == "snn-" + run
            assert row["network_names"] == {kind: "snn-" + run + "-" + kind for kind in ("dmz", "backend")}
            for j, kind in enumerate(("dmz", "backend")):
                real, offline = row[kind + "_cidr"], row["neighbour_" + kind + "_cidr"]
                assert real == f"172.27.{225 + i*2 + j}.0/24"
                assert real not in networks and offline not in networks and real != offline
                networks.update((real, offline))
        results["allocations"][f"n={n}"] = {"allocation_sha256": first["allocation_sha256"],
                                               "networks": sorted(networks)}
        if n != 3:
            refused(f"graduation n={n}", plan, dict(req, mode="graduation"))
    assert plan(fixture("template"))["request"]["mode"] == "simultaneous"


def invalid_inputs():
    base, inv = fixture("graduation"), fixture("inventory")
    for key in set(base) - {"mode"}:
        refused("missing " + key, plan, {k: v for k, v in base.items() if k != key})
    for key, values in {
        "unexpected": [0], "schema_version": [True, 1.0, 2, None], "mode": ["grad", "", None],
        "n": [True, False, 1, 9, -1, "3", 3.0, None], "cohort": ["", "A", "aa-b", "9a", "x"*13, "a\n"],
        "pool": ["10.0.0.0/15", "10.0.0.0/25", "172.32.0.0/16", "127.0.0.0/16", "::/16",
                 "10.0.1.1/22", "10.0.0.0/255.255.0.0", "10.0.0.0/016", "192.167.0.0/16", None],
        "job_root": ["/", "relative", "/job/../bad", "/job/./a", "/job//a", "//bad", "/job/",
                     "/a\\b", "/a\n", None]
    }.items():
        for i, value in enumerate(values):
            refused(f"invalid {key} #{i}", plan, {**base, key: value})
    for key in inv:
        refused("missing inventory " + key, plan, base, {k: v for k, v in inv.items() if k != key})
    for key, val in (("routes", []), ("interfaces", []), ("networks", inv["networks"] * 2),
                     ("resources", dict(inv["resources"], eligible_cpu=True)),
                     ("docker", {"/run/docker.sock": inv["docker"]["/run/docker.sock"] * 2}),
                     ("host", dict(inv["host"], release="22.04"))):
        refused("invalid inventory " + key, plan, base, {**inv, key: val})
    changed = deepcopy(inv)
    changed["interfaces"] = changed["interfaces"][:1]
    refused("missing Multipass prefix", plan, base, changed)
    changed = deepcopy(inv)
    changed["docker"]["/run/docker.sock"].clear()
    refused("empty Docker network inventory", plan, base, changed)
    refused("duplicate JSON key", lambda: json.loads('{"n":2,"n":3}', object_pairs_hook=p.pairs_to_object))
    for key, value in [("package_sha256", "a"*64), ("job_id", "job"), ("source_commit", "a"*40),
                       ("allocation_sha256", "f"*64), ("plan_sha256", "f"*64), ("policy", {})]:
        damage = plan()
        damage[key] = value
        refused("changed " + key, p.validate, damage)
    for key, value in (("slot", "01"), ("lab_id", "n-grad3-01"), ("evidence_path", "slots/01/nested"),
                       ("backend_cidr", "172.27.225.0/24"), ("job_id", "another")):
        damage = plan()
        damage["slots"][1][key] = value
        del damage["plan_sha256"]
        damage["plan_sha256"] = p.digest(damage)
        refused("rehashed slot " + key, p.validate, damage)


def ranges():
    req, inv = fixture("graduation"), fixture("inventory")
    for mask in (23, 24):
        refused(f"/{mask} exhaustion", plan, dict(req, pool=f"192.168.8.0/{mask}"))
    for pool in ("10.0.0.0/16", "172.16.0.0/16", "172.31.0.0/16", "192.168.0.0/16"):
        p.validate(plan(dict(req, pool=pool)))
    for key, row in (("instances", dict(name="snn-grad3-03", cpu=0, state="Stopped", ipv4=[])),
                     ("networks", dict(name="snn-grad3-03-dmz", type="bridge")),
                     ("interfaces", dict(name="snn-grad3-02-backend", addresses=[]))):
        refused(key + " collision", plan, req, {**inv, key: [*inv[key], row]})
    docker = inv["docker"]["/run/docker.sock"][0]
    docker["name"] = "snn-grad3-03-backend"
    refused("docker collision", plan, req, inv)
    docker["name"] = "bridge"
    # Skip 224–230 via a combination of broad, interface, /32 VM and Docker conflicts.
    req["pool"] = "172.29.224.0/19"
    inv["routes"][1]["dst"] = "172.29.224.0/22"
    inv["interfaces"][0]["addresses"].append("172.29.228.1/24")
    inv["instances"].append(dict(name="existing", cpu=1, state="Running", ipv4=["172.29.229.14"]))
    docker["subnets"].append("172.29.230.0/24")
    one = plan(req, inv)
    inv["routes"].reverse()
    inv["interfaces"].reverse()
    assert one["inventory"] == plan(req, inv)["inventory"]
    assert len(one["exclusions"]) == 7
    slot = one["slots"][0]
    assert [slot["dmz_cidr"], slot["backend_cidr"]] == ["172.29.231.0/24", "172.29.232.0/24"]
    assert not any(slot[k].startswith("172.29.") for k in slot if k.startswith("neighbour_"))
    results["allocations"]["legacy_ranges"] = {"exclusions": one["exclusions"],
                                                "allocation_sha256": one["allocation_sha256"]}


def thresholds():
    for mode, peak in (("graduation", 2), ("simultaneous", 3)):
        req = dict(fixture("graduation"), mode=mode)
        for shared in (True, False):
            inv = fixture("inventory")
            if not shared:
                inv["host"]["storage_device"] = "8:2"
            resources = inv["resources"]
            resources.update(eligible_cpu=peak*2, available_memory_bytes=peak*4*G,
                             storage_free_bytes=(24*peak+shared)*G,
                             evidence_free_bytes=(24*peak+1)*G if shared else G)
            admission = plan(req, inv)["admission"]
            key = mode + (" shared" if shared else " separate")
            results["admissions"][key] = admission
            assert admission["required"]["disk_bytes"] == (24*peak+shared)*G
            assert admission["predicted_peak_ceiling"] == peak
            for name in resources:
                resources[name] -= 1
                refused(key + " below " + name, plan, req, inv)
                resources[name] += 1

    req, inv = fixture("graduation"), fixture("inventory")
    inv["instances"].append(dict(name="existing", cpu=3, state="Running", ipv4=["10.97.0.33"]))
    inv["resources"].update(eligible_cpu=7, available_memory_bytes=8*G, storage_free_bytes=49*G)
    base = plan(req, inv)
    inv["instances"].append(dict(name="snn-grad3-02", cpu=2, state="Running", ipv4=["10.97.0.10"]))
    r = inv["resources"]
    r.update(available_memory_bytes=4*G, storage_free_bytes=25*G)
    report = p.reconcile(base, inv, ["02"], 1)
    assert report["committed_cpu"] == 5 and report["available"]["cpu"] == 2
    assert report["required"] == dict(cpu=2, memory_bytes=4*G, disk_bytes=25*G, evidence_bytes=G)
    results["admissions"]["replacement"] = report
    with patch.object(p, "collect", return_value=inv):
        assert p.recheck(base, ["02"], 1) == inv
    for key in ("eligible_cpu", "available_memory_bytes", "storage_free_bytes"):
        r[key] -= 1
        refused("replacement " + key, p.reconcile, base, inv, ["02"], 1)
        r[key] += 1
    stale = deepcopy(inv)
    stale["instances"][1]["ipv4"].append("172.27.227.1")
    p.reconcile(base, stale, ["02"], 1)
    stale["instances"][1]["ipv4"].append("172.27.229.1")
    refused("resident overlaps 03", p.reconcile, base, stale, ["02"], 1)
    refused("duplicate resident", p.reconcile, base, inv, ["02", "02"], 0)
    refused("excessive peak", p.reconcile, base, inv, ["02"], 2)
    stale = deepcopy(inv)
    stale["instances"].append(dict(name="snn-grad3-01", cpu=0, state="Stopped", ipv4=[]))
    refused("01 stopped but present", p.reconcile, base, stale, ["02"], 1)
    stale = deepcopy(inv)
    stale["instances"][0].update(cpu=0, state="Stopped", ipv4=[])
    refused("unrelated VM state", p.reconcile, base, stale, ["02"], 1)
    for key in ("host", "networks", "routes", "interfaces", "docker"):
        stale = deepcopy(inv)
        if key == "host":
            stale[key]["name"] = "replacement"
        elif key == "docker":
            stale[key].clear()
        elif key == "routes":
            stale[key][1]["dst"] = "172.27.228.0/24"
        else:
            stale[key][0]["name"] = "other"
        refused("drift " + key, p.reconcile, base, stale, ["02"], 1)


def adapter():
    with TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
        home = Path(tmp)
        jobs = home / "jobs"
        jobs.mkdir(mode=0o700)
        job = jobs / "job"
        req = dict(fixture("graduation"), job_root=str(job))
        with patch.object(p, "collect", return_value=fixture("inventory")):
            p.validate(p.create(req, PIN))
            assert not job.exists()
            job.mkdir()
            refused("occupied job", p.create, req, PIN)
            job.rmdir()
            job.symlink_to(home / "missing")
            refused("broken link", p.create, req, PIN)
            job.unlink()
            (home / "redirect").symlink_to(jobs)
            refused("redirected parent", p.create, dict(req, job_root=str(home / "redirect/job")), PIN)
            refused("outside home", p.create, dict(req, job_root=str(home.parent / "outside")), PIN)
            jobs.chmod(0o755)
            refused("public job parent", p.create, req, PIN)
            jobs.chmod(0o700)
            old = jobs / "old"
            old.mkdir(mode=0o700)
            (old / "plan.json").write_text(json.dumps(plan(req)))
            refused("retained cohort", p.create, req, PIN)
            refused("nested job", p.create, dict(req, cohort="other", job_root=str(old/"new")), PIN)

        cg = home / "cgroup"
        (cg / "user/a").mkdir(parents=True)
        (cg / "cgroup.controllers").write_text("cpu memory")
        membership = home / "membership"
        membership.write_text("0::/user/a")
        (cg / "user/cpu.max").write_text("490000 100000")
        (cg / "user/a/cpu.max").write_text("max 100000")
        (cg / "user/memory.max").write_text(str(9*G))
        (cg / "user/memory.current").write_text(str(G))
        assert p._limits(12, 10*G, cg, membership) == (4, 8*G)
        assert p._limits(3, 7*G, cg, membership) == (3, 7*G)
        mounts = home / "mountinfo"
        mounts.write_text("1 2 7:9 / / rw\n2 1 8:3 / /var/snap rw\n")
        with patch.object(p, "_device", return_value="8:3"):
            path = Path("/var/snap/multipass")
            assert p._storage(path, path.parent, mounts) == "8:3"
            mounts.write_text(mounts.read_text() + "3 2 8:4 / /var/snap/multipass/vault rw\n")
            refused("ambiguous backing mount", p._storage, path, path.parent, mounts)

        raw = {"instances": {"list": [{"name": "other", "state": "Running", "ipv4": ["10.1.0.5"]}]},
               "networks": {"list": [{"name": "mpqemubr0", "type": "bridge"}]},
               "routes": [{"dst": "default", "dev": "eth0"}, {"dst": "10.1.0.5", "dev": "mpqemubr0"}],
               "addresses": [{"ifname": "mpqemubr0", "addr_info": [
                   {"local": "10.1.0.1", "prefixlen": 24, "family": "inet"}]}],
               "/run/docker.sock": {"networks": fixture("inventory")["docker"]["/run/docker.sock"]}}
        fake = dict(raw=raw, host="ubuntu", errors=[], os=dict(ID="ubuntu", VERSION_ID="24.04"),
                    architecture="x86_64", kernel="6.8", driver="qemu",
                    versions=dict(python="3.12.3", multipass="multipass   1\nmultipassd  1"),
                    resources=dict(storage_path="/var/snap/multipass", disk_probe_path="/var/snap",
                                   available_cpu=10, available_disk_bytes=49*G, available_memory_bytes=8*G))
        with (patch.object(p.preflight, "collect", return_value=fake) as reader,
              patch.object(p.preflight, "probe", return_value="2") as cpus,
              patch.object(p, "_storage", return_value="8:3"),
              patch.object(p, "_limits", return_value=(6, 8*G)),
              patch.object(p, "_device", return_value="8:3"),
              patch.object(p, "_boot_id", return_value=fixture("inventory")["host"]["boot_id"]),
              patch.object(p.shutil, "disk_usage") as usage):
            usage.return_value.free = 49*G
            live = p.collect(job)
            reader.assert_called_once_with(None, jobs, ranges=(), check_resources=False)
            assert cpus.call_args.args[0] == ["multipass", "get", "local.other.cpus"]
            assert not job.exists() and live["instances"][0]["cpu"] == 2
            assert {r["dst"] for r in live["routes"]} == {"0.0.0.0/0", "10.1.0.5/32"}
            assert plan(req, live)["admission"]["available"]["cpu"] == 4
            cpus.return_value = None
            refused("unknown VM commitment", p.collect, job)
            cpus.return_value = "2"
            fake["errors"] = ["Docker inventory unavailable"]
            refused("incomplete read-only snapshot", p.collect, job)
            fake["errors"] = []
            del raw["addresses"]
            refused("missing interface evidence", p.collect, job)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required for test execution")
    valid_counts()
    invalid_inputs()
    ranges()
    thresholds()
    adapter()
    results["result"] = "PASS"
    results["negative_tests"] = len(results["refusals"])
    print(json.dumps(results, sort_keys=True, indent=2))
