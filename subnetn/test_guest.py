"""Offline tests for guest rendering and collector barriers. No guest is launched."""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, sys.argv[1])
sys.argv[0] = sys.argv[1]
import live_overlap as live
import n_gate
import n_guest
import n_review
import paired_preflight


def config(number, dmz="172.29.231", backend="172.29.232"):
    slot = f"{number:02d}"
    run = "check-" + slot
    vm = "snn-" + run
    return dict(slot=slot, vm_name=vm, run_id=run, lab_id="n-" + run, job_id="fixture",
                resources=paired_preflight.RESOURCES, network_names={k: vm + "-" + k for k in ("dmz", "backend")},
                evidence_path="slots/" + slot, dmz_cidr=dmz + ".0/24", backend_cidr=backend + ".0/24",
                neighbour_dmz_cidr=f"198.18.{2*number-2}.0/24", neighbour_backend_cidr=f"198.18.{2*number-1}.0/24")


def frame(source, destination, body=b"", flags=16, seq=1, ack=1):
    """A minimal Linux cooked-v2 capture fixture. Never sent to an interface."""
    segment = struct.pack("!HHIIBBHHH", source[1], destination[1], seq, ack, 80, flags, 0, 0, 0) + body
    addresses = IPv4Address(source[0]).packed + IPv4Address(destination[0]).packed
    ip = struct.pack("!BBHHHBBH", 69, 0, 20 + len(segment), 0, 0, 64, 6, 0) + addresses + segment
    return b"\x08\x00" + bytes(18) + ip


def capture(decoder, observer):
    client, sql = (observer, 40001), (decoder.DB_CLIENT, 40002)
    # Independently spell out the two PostgreSQL DataRow records. Split the
    # first record across segments so a raw byte search cannot pass.
    rows = (b"D\0\0\0\x17\0\x02\0\0\0\x011\0\0\0\x08notebook"
            b"D\0\0\0\x15\0\x02\0\0\0\x012\0\0\0\x06pencil")
    frames = [frame(client, decoder.WEB, b"GET /items HTTP/1.1\r\n\r\n"),
              frame(sql, decoder.DB, flags=2, seq=9, ack=0),
              frame(decoder.DB, sql, flags=18, seq=19, ack=10),
              frame(sql, decoder.DB, seq=10, ack=20),
              frame(sql, decoder.DB, decoder.QUERY_MESSAGE, seq=10, ack=20),
              frame(decoder.DB, sql, rows[:19], seq=20),
              frame(decoder.DB, sql, rows[19:], seq=39),
              frame(decoder.WEB, client, b"HTTP/1.0 200 OK\r\n\r\n" + json.dumps(live.ITEMS).encode())]
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)
    return data + b"".join(struct.pack("<IIII", 100, i, len(f), len(f)) + f for i, f in enumerate(frames))


class Guest(unittest.TestCase):
    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()

    def test_render(self):
        seen = set()
        for i, addresses in enumerate([("172.29.231", "172.29.232"), ("10.0.0", "10.0.255"),
                                        ("192.168.100", "192.168.225"), ("172.28.232", "172.28.231")], 1):
            cfg = config(i, *addresses)
            before = paired_preflight.digest(cfg)
            tree = self.temp / str(i)
            kit = tree / "diagnostic-kit"
            lab = kit / "vn-lab"
            with n_review.trusted(tree, cfg, "simultaneous") as (run, _, reviewer):
                self.assertEqual(paired_preflight.digest(cfg), before)
                self.assertEqual(json.loads((tree / "identity.json").read_text()), cfg)
                for path, name in ((tree, "SHA256SUMS"), (kit, "KIT-SHA256SUMS"), (lab, "SHA256SUMS")):
                    subprocess.run(("sha256sum", "--quiet", "-c", name), cwd=path, check=True)
                self.assertEqual(run.labtools.V2_MANIFEST, live.digest(lab / "SHA256SUMS"))
                for base in (tree, lab):
                    model = (base / "docker-compose.yml").read_text()
                    for network in cfg["network_names"].values():
                        self.assertIn("name: " + network, model)
                    for key in ("dmz_cidr", "backend_cidr"):
                        self.assertIn("subnet: " + cfg[key], model)
                    for path in live.CONTAINER_INPUTS:
                        self.assertEqual((base/path).stat().st_mode & 0o777, 0o644)
                    self.assertIn(run.labtools.ALLOW_RULE, (base / "db/pg_hba.conf").read_bytes())
                for source in tree.rglob("*.py"):
                    compile(source.read_text(), str(source), "exec")
                self.assertEqual(run.labtools.WEB, addresses[0] + ".10")
                self.assertEqual(run.labtools.DATABASE, addresses[1] + ".20")
                self.assertEqual(reviewer.TARGET_WEB, run.labtools.WEB)
                self.assertEqual(reviewer.TARGET_POSTGRES, run.verify_dns.DB[0])
                assembler = run.assemble
                mapping = n_guest.neighbours(cfg)
                self.assertTrue(seen.isdisjoint(mapping.values()))
                seen.update(mapping.values())
                for original, target in mapping.items():
                    self.assertEqual(assembler._neighbor_address(IPv4Address(original).packed), IPv4Address(target).packed)
                packet = frame((reviewer.TARGET_OBSERVER, 40001), run.verify_dns.WEB, b"GET /items HTTP/1.1\r\n")
                neighbour = assembler._neighbor_frame(packet)
                decoded = run.verify_dns.unpack_network(neighbour, 1, 100)
                self.assertTrue(reviewer.target_packet(run.verify_dns.unpack_network(packet, 1, 100)))
                self.assertFalse(reviewer.target_packet(decoded))
                self.assertEqual(decoded.destination[0], mapping[reviewer.TARGET_WEB])
                self.assertEqual(assembler._checksum(neighbour[20:40]), 0)
                pseudo = neighbour[32:40] + struct.pack("!BBH", 0, 6, len(neighbour)-40)
                self.assertEqual(assembler._checksum(pseudo + neighbour[40:]), 0)
                logs = [assembler.Log(i, i, service, "test") for i, service in enumerate(("web", "postgresql"), 1)]
                rows, _, _ = assembler._shared_logs(([], logs, []), (0, 0, 0), None)
                self.assertEqual([r["address"] for r in rows], [mapping[reviewer.TARGET_WEB], mapping[reviewer.TARGET_POSTGRES]])
                if i == 1:
                    case = run.labtools.stage_lab(lab, self.temp / "case")
                    for path in live.CONTAINER_INPUTS:
                        self.assertEqual((case/path).stat().st_mode & 0o777, 0o644)
            with n_review.trusted(self.temp / ("again" + str(i)), cfg, "simultaneous") as (run, _, _):
                self.assertEqual(live.digest(tree / "SHA256SUMS"), live.digest(run.KIT.parent / "SHA256SUMS"))

    def test_gate_sets(self):
        for n in range(2, 9):
            self.assertEqual([n_guest.phases(f"{i:02d}", "simultaneous") for i in range(1, n+1)],
                             [{"01": "ready", "12": "last"}] + [{"01": "ready", "06": "mid"}] * (n-1))
        self.assertEqual([n_guest.phases(f"{i:02d}", "graduation") for i in (1, 2, 3)],
                         [{"01": "ready", "12": "last"}, {"01": "ready", "06": "mid"}, {"01": "ready"}])
        with self.assertRaises(ValueError):
            n_guest.neighbours(dict(config(1), neighbour_dmz_cidr="172.29.231.0/24"))
        with self.assertRaises(ValueError):
            n_guest.phases("04", "graduation")

    def test_gate_and_positive_control(self):
        tree = self.temp / "staged"
        with n_review.trusted(tree, config(2), "graduation") as (run, _, reviewer):
            from tools import n_gate as gate
            self.assertEqual(gate.GATES, {"01": "ready", "06": "mid"})
            output = subprocess.check_output((sys.executable, "-IB", "gate.py", "sample", "06"), cwd=tree)
            self.assertIsNone(json.loads(output))
            decoder = run.verify_dns
            prefix = capture(decoder, reviewer.TARGET_OBSERVER)
            pcap = self.temp / "sample.pcap"
            observation = dict(status=200, body=live.ITEMS, path="items", phase="mid", seconds=0.1,
                               started=99, ended=101)
            for modified in (prefix.replace(b"SELECT", b"DELETE"), prefix.replace(b"pencil", b"eraser", 1),
                             prefix.replace(b"notebook", b"bookmark"), prefix.replace(b"200 OK", b"503 NO")):
                pcap.write_bytes(modified)
                with self.assertRaises(ValueError):
                    n_gate.check_positive(decoder.decode_pcap(pcap), observation, decoder)
            pcap.write_bytes(prefix)
            self.assertEqual(n_gate.check_positive(decoder.decode_pcap(pcap), observation, decoder),
                             {"get": 1, "sql": 5, "rows": 6, "response": 8})
            session = "f" * 64
            controller = dict(Id=session, Path="tcpdump", State=dict(Running=True, Paused=False, Pid=500),
                              HostConfig=dict(NetworkMode="container:" + "a"*64))
            containers = []
            for number, name in enumerate(("web", "db", "observer")):
                labels = {"com.docker.compose.project": "steve-vn", "com.docker.compose.service": name}
                containers.append(dict(Id="abc"[number]*64, State=dict(Running=True, Paused=False, Pid=501+number),
                                       HostConfig=dict(PublishAllPorts=False, PortBindings={}, Privileged=False),
                                       NetworkSettings=dict(Ports={}), Config=dict(Labels=labels)))

            listed = [c["Id"] for c in containers]
            def docker(held, verb, *args):
                if verb == "ps":
                    self.assertIn("--no-trunc", args)
                    return " ".join(listed).encode()
                if verb == "inspect":
                    return json.dumps([controller, *containers])
                self.assertEqual((verb, *args), ("exec", session, "cat", "/tmp/denial.pcap"))
                return pcap.read_bytes()

            gate._docker = docker
            gate.PROGRESS = self.temp / "progress"
            gate._start = lambda pid: pid + 100
            gate._boot = lambda: "synthetic"
            for extra in ([], [session]):
                listed[:] = [c["Id"] for c in containers] + extra
                self.assertEqual(gate._inspect({"session":session})[0],500)
                listed.append("e"*64)
                with self.assertRaisesRegex(ValueError, "service set"):
                    gate._inspect({"session":session})
                listed.pop()
            gate.MAX_HOLD_NS = 5 * 10**9
            with self.assertRaises(ValueError):
                gate._remaining({"held_since_ns": time.monotonic_ns()-gate.MAX_HOLD_NS})
            directory = gate._directory("06")
            directory.mkdir(parents=True)
            for i in range(1, 6):
                card = directory.parents[1] / "reviewer-summaries" / f"case-{i:02d}" / "public.json"
                card.parent.mkdir(parents=True)
                card.write_text("{}")
            gate.PROGRESS.write_text("".join(f"case-{i:02d}\n" for i in range(1, 6)))
            with ThreadPoolExecutor(max_workers=1) as pool:
                collector = pool.submit(gate.active_case, (), directory, session, lambda *_: observation,
                                        run.labtools.validate_response)
                deadline = time.monotonic() + 4
                while not (directory/"held.json").exists():
                    if collector.done():
                        collector.result()
                    self.assertLess(time.monotonic(), deadline, "Collector stalled")
                    time.sleep(0.01)
                held = json.loads(gate.command("sample", "06"))
                self.assertEqual(held["completed"], 5)
                self.assertEqual((directory/"active.pcap").read_bytes(), prefix)
                self.assertEqual(held["capture_bytes"], len(prefix))
                self.assertEqual(gate.command("compose", "06"), str(directory / "vn-lab/docker-compose.yml"))
                containers[0]["HostConfig"]["PublishAllPorts"] = True
                with self.assertRaisesRegex(ValueError, "published"):
                    gate.command("sample", "06")
                containers[0]["HostConfig"]["PublishAllPorts"] = False
                controller["State"]["Pid"] += 1
                with self.assertRaisesRegex(ValueError, "restarted"):
                    gate.command("sample", "06")
                controller["State"]["Pid"] -= 1
                pcap.write_bytes(prefix[:-1])
                with self.assertRaisesRegex(ValueError, "prefix"):
                    gate.command("sample", "06")
                pcap.write_bytes(prefix)
                ack = json.loads(gate.command("release", "06", "h000001"))
                collector.result(timeout=1)
                self.assertFalse((directory/"active.pcap").exists())
                self.assertEqual(ack, dict(held, guest_ns=ack["guest_ns"], action_id="h000001"))
                self.assertGreater(ack["guest_ns"], held["guest_ns"])
                self.assertEqual(ack, json.loads((directory/"released.json").read_text()))
                with self.assertRaises(ValueError):
                    gate.command("release", "06", "h000002")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
