"""Render one private copy of the pinned appliance for a paired diagnosis."""
import live_overlap as live


# Installed in the common lab helper. Both collectors call this with tcpdump
# listening and before they open their scored observation windows.
ACTIVE_CASE = r'''
def active_case(compose, directory):
    name = directory.name
    progress = Path("/tmp/diag-progress")
    with progress.open("x" if name == "case-01" else "a") as stream:
        stream.write(name + "\n")
    if name not in GATES:
        return

    ready, release, timeout = GATES[name]
    marker, signal = Path("/tmp/diag-" + ready), Path("/tmp/diag-" + release)
    observation = request(compose, ready, "items")
    validate_response(observation)
    (directory / "barrier.json").write_text(json.dumps(observation, sort_keys=True) + "\n")
    require(not marker.exists() and not signal.exists(), f"Stale coordination files for {name}")
    pending = marker.with_suffix(".pending")
    pending.write_text(name + "\n")
    pending.replace(marker)
    deadline = time.monotonic() + timeout
    while not signal.is_file():
        require(time.monotonic() < deadline, f"Timed out waiting for {signal} in {name}")
        time.sleep(0.25)


'''


def replace(path, old, new):
    text = path.read_text()
    live.require(text.count(old) == 1, f"Unexpected diagnostic source in {path.name}: {old!r}")
    path.write_text(text.replace(old, new))


def seal(root, name):
    manifest = root / name
    manifest.write_text("".join(f"{live.digest(path)}  {path.relative_to(root)}\n"
                                for path in sorted(root.rglob("*")) if path.is_file() and path != manifest))
    return live.digest(manifest)


def render_neighbors(assembler, config):
    # Keep the original 172.29 distractors in the offline shared traces.
    # Packet headers and service logs must map to the same synthetic lane.
    neighbors = {live.render(ip, config): ip.replace("172.28.", "172.29.")
                 for ip in live.BASE_ADDRESSES if "/" not in ip}
    live.require(neighbors.keys().isdisjoint(neighbors.values()), "Synthetic neighbor overlaps the lab")
    replace(assembler, "import json\n", "from ipaddress import IPv4Address\nimport json\n")
    replace(assembler, "_SERVICE_ADDRESS = ", f"_NEIGHBORS = {neighbors!r}\n_SERVICE_ADDRESS = ")
    replace(assembler, r'''    if address.startswith(b"\xac\x1c") and address[2] in (231, 232):
        return b"\xac\x1d" + address[2:]''',
            '''    key = str(IPv4Address(address))
    if key in _NEIGHBORS:
        return IPv4Address(_NEIGHBORS[key]).packed''')
    replace(assembler, 'address.replace("172.28.", "172.29.", 1)', "_NEIGHBORS[address]")


def render(tree, config):
    """Transform the raw lab tree in place, sealing inner dependencies first."""
    kit = tree / "diagnostic-kit"
    lab = kit / "vn-lab"
    helper = kit / "tools/SubNetZero-Denial.py"
    names = {"dmz": config["network_names"]["dmz"], "internal": config["network_names"]["backend"]}
    tree.chmod(0o700)
    for path in tree.rglob("*"):
        if path.is_dir():
            path.chmod(0o700)
        elif path.name not in ("SHA256SUMS", "KIT-SHA256SUMS"):
            path.write_text(live.render(path.read_text(), config))
            if path.name == "isolation.py":
                replace(path, "MODE = ", f"def network_name(key):\n    return {names!r}[key]\n\n\nMODE = ")

    render_neighbors(kit / "tools/assemble.py", config)
    live.dump(tree / "identity.json", config)
    check = "sha256sum --quiet -c SHA256SUMS\n"
    replace(tree / "guest.sh", check, check + "cp identity.json output/identity.json\n")
    replace(tree / "guest.sh", "    trap - EXIT\n",
            "    trap - EXIT\n    if [[ -f /tmp/diag-progress ]]; then cp /tmp/diag-progress output/; fi\n")

    gates = {"case-01": ("ready", "go", 1800)}
    if config["lab_id"] == "two-b":
        gates["case-06"] = ("mid", "resume", 2400)
    anchor = "def capture_ready(capture):"
    replace(helper, anchor, f"GATES = {gates!r}\n" + ACTIVE_CASE + anchor)
    for script, directory in (("collect_db.py", "private"), ("collect_dns.py", "work")):
        anchor = "        labtools.capture_ready(capture)\n"
        replace(kit / script, anchor, anchor + f"        labtools.active_case(compose, {directory})\n")

    # stage_lab copies fresh inputs for each case. copyfile drops source modes
    # and the operator's private umask would hide these files from the services.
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
