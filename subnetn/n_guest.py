"""Materialise one trusted diagnostic kit using only a pinned slot map."""
from ipaddress import IPv4Network
from pathlib import Path
import re
import sys
from zipfile import ZipFile

from diag_guest import replace, seal
import live_overlap as live


def neighbours(config):
    """The assembler never sends traffic. Translate only known synthetic endpoints."""
    fields = ("dmz_cidr", "backend_cidr", "neighbour_dmz_cidr", "neighbour_backend_cidr")
    networks = [IPv4Network(config[name]) for name in fields]
    live.require(len(set(networks)) == 4 and all(net.prefixlen == 24 for net in networks),
                 "Expected four disjoint /24s")
    live.require(re.fullmatch("0[1-8]", config["slot"]), "Invalid guest slot")
    mapping = {"127.0.0.1": f"127.0.0.{1 + int(config['slot'])}"}
    for number, offsets in enumerate(((10, 30), (10, 20, 30))):
        for offset in offsets:
            mapping[str(networks[number][offset])] = str(networks[number + 2][offset])
    live.require(len(mapping) == len(set(mapping.values())) == 6 and mapping.keys().isdisjoint(mapping.values()),
                 "Ambiguous distractor addresses")
    return mapping


def phases(slot, mode):
    live.require(mode in ("simultaneous", "graduation"), "Invalid guest mode")
    live.require(mode != "graduation" or slot in ("01", "02", "03"), "Invalid graduation slot")
    gates = {"01": "ready"}
    if slot == "01":
        gates["12"] = "last"
    elif mode != "graduation" or slot != "03":
        gates["06"] = "mid"
    return gates


def _distractors(kit, mapping):
    assembler = kit / "tools/assemble.py"
    replace(assembler, "import json\n", "from ipaddress import IPv4Address\nimport json\n")
    replace(assembler, "_SERVICE_ADDRESS = ", f"_NEIGHBORS = {mapping!r}\n_SERVICE_ADDRESS = ")
    # Preserve the pinned assembler's IPv4 and transport checksum recalculation.
    replace(assembler, r'''    if address.startswith(b"\xac\x1c") and address[2] in (231, 232):
        return b"\xac\x1d" + address[2:]
    if address == b"\x7f\x00\x00\x01":
        return b"\x7f\x00\x00\x02"
    return address''',
            '''    key = str(IPv4Address(address))
    return IPv4Address(_NEIGHBORS.get(key, key)).packed''')
    replace(assembler, 'address.replace("172.28.", "172.29.", 1)', "_NEIGHBORS[address]")
    replace(kit / "run.py", 'frame.source[0].startswith("172.29.") or frame.source[0] == "127.0.0.2"',
            "frame.source[0] in assemble._NEIGHBORS.values()")


def _gates(tree, slot, gates):
    kit = tree / "diagnostic-kit"
    module = kit / "tools/n_gate.py"
    with ZipFile(Path(sys.argv[0]).resolve()) as package:
        module.write_bytes(package.read("n_gate.py"))
    replace(module, "SLOT = None", f"SLOT = {slot!r}")
    replace(module, "GATES = {}", f"GATES = {gates!r}")
    (tree / "gate.py").write_text('''from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "diagnostic-kit"))
from tools.n_gate import main

main()
''')
    for script, directory in (("collect_db.py", "private"), ("collect_dns.py", "work")):
        anchor = "        labtools.capture_ready(capture)\n"
        hook = ("        from tools.n_gate import active_case\n"
                f"        active_case(compose, {directory}, capture, labtools.request, labtools.validate_response)\n")
        replace(kit / script, anchor, anchor + hook)
    # Allow the bounded pair checks in the eight-guest mode as well as the
    # original scored requests. The filters and sampling windows are unchanged.
    for path in (kit / "collect_dns.py", kit / "tools/SubNetZero-Denial.py"):
        replace(path, '"-c", "512", "-w"', '"-c", "2048", "-w"')
    check = "sha256sum --quiet -c SHA256SUMS\n"
    replace(tree / "guest.sh", check, check + "cp identity.json output/identity.json\n")
    replace(tree / "guest.sh", "    trap - EXIT\n",
            "    trap - EXIT\n    if [[ -f /tmp/diag-progress ]]; then cp /tmp/diag-progress output/; fi\n")
    replace(tree / "guest.sh", "set -euo pipefail\n", "set -euo pipefail\numask 077\n")


def render(tree, config, mode="simultaneous"):
    """Render an unmodified embedded lab tree and seal it from inner to outer."""
    mapping = neighbours(config)
    gates = phases(config["slot"], mode)
    kit = tree / "diagnostic-kit"
    lab = kit / "vn-lab"
    helper = kit / "tools/SubNetZero-Denial.py"
    names = {"dmz": config["network_names"]["dmz"], "internal": config["network_names"]["backend"]}
    tree.chmod(0o700)
    for path in tree.rglob("*"):
        live.require(not path.is_symlink(), "Unexpected symlink in guest source")
        if path.is_dir():
            path.chmod(0o700)
        elif path.name not in ("SHA256SUMS", "KIT-SHA256SUMS"):
            path.write_text(live.render(path.read_text(), config))
            if path.name == "isolation.py":
                replace(path, "MODE = ", f"def network_name(key):\n    return {names!r}[key]\n\n\nMODE = ")

    _distractors(kit, mapping)
    _gates(tree, config["slot"], gates)
    live.dump(tree / "identity.json", config)

    # The collector creates a fresh lab per case. Only these non-secret
    # service inputs need to be readable by a non-owner process.
    copy = "        shutil.copyfile(source / name, target)\n"
    replace(helper, copy, copy + f"        if name in {live.CONTAINER_INPUTS!r}:\n            target.chmod(0o644)\n")
    digest = seal(lab, "SHA256SUMS")
    replace(helper, 'V2_MANIFEST = "87f6c93f4c5fda06488051cc0b2e6c5e15b0c568739d4b0088f72abf99091680"',
            f'V2_MANIFEST = "{digest}"')
    seal(kit, "KIT-SHA256SUMS")
    seal(tree, "SHA256SUMS")
    inputs = {root / name for root in (tree, lab) for name in live.CONTAINER_INPUTS}
    for path in tree.rglob("*"):
        if path.is_file():
            path.chmod(0o644 if path in inputs else 0o600)
