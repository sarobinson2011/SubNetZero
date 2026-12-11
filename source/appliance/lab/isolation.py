"""Verify the intended Compose model and the actual Linux bridges."""

import ipaddress
import json
from pathlib import Path
import subprocess
import sys

DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
MODE = "com.docker.network.bridge.gateway_mode_ipv4"
BRIDGE = "com.docker.network.bridge.name"
NETWORKS = {
    "dmz": ("br-vn-dmz", "172.28.231.0/24"),
    "internal": ("br-vn-db", "172.28.232.0/24"),
}
ENDPOINTS = {
    "web": {"dmz": "172.28.231.10", "internal": "172.28.232.10"},
    "db": {"internal": "172.28.232.20"},
    "observer": {"dmz": "172.28.231.30", "internal": "172.28.232.30"},
}


def require(condition, message):
    if not condition:
        raise SystemExit(f"Isolation check failed: {message}")


def load(*command):
    return json.loads(subprocess.check_output(command))


def check_model(model):
    require(model["name"] == "steve-vn", "unexpected project name")
    require(set(model["networks"]) == set(NETWORKS), "unexpected network set")
    require(set(model["services"]) == set(ENDPOINTS), "unexpected service set")
    for key, (bridge, subnet) in NETWORKS.items():
        network = model["networks"][key]
        require(
            network["name"] == f"steve-vn-{key}"
            and network["driver"] == "bridge"
            and network["internal"] is True
            and not network.get("enable_ipv6")
            and not network.get("external")
            and network["driver_opts"] == {BRIDGE: bridge, MODE: "isolated"}
            and [item["subnet"] for item in network["ipam"]["config"]] == [subnet],
            f"{key} must be an isolated IPv4 bridge on {subnet}",
        )
    for name, expected in ENDPOINTS.items():
        service = model["services"][name]
        attached = {key: entry.get("ipv4_address") for key, entry in service["networks"].items()}
        require(attached == expected, f"unexpected addresses for {name}")
        require(
            not any(service.get(key) for key in ("network_mode", "ports", "privileged")),
            f"unsafe network settings for {name}",
        )
        require(
            str(service["sysctls"].get("net.ipv4.ip_forward")) == "0"
            and str(service["sysctls"].get("net.ipv6.conf.all.disable_ipv6")) == "1",
            f"IP forwarding or IPv6 settings changed for {name}",
        )


def check_host_routes():
    for route in load("ip", "-j", "-4", "route", "show", "table", "all"):
        destination = route.get("dst", "default")
        if destination in ("default", "0.0.0.0/0"):
            continue
        network = ipaddress.ip_network(destination, strict=False)
        for _, subnet in NETWORKS.values():
            require(not network.overlaps(ipaddress.ip_network(subnet)), f"host route overlaps {subnet}: {destination}")


def bridge_addresses(bridge):
    [link] = load("ip", "-j", "-d", "address", "show", "dev", bridge)
    require(link.get("linkinfo", {}).get("info_kind") == "bridge", f"{bridge} is not a Linux bridge")
    return [ipaddress.ip_address(item["local"]) for item in link.get("addr_info", [])]


def check_bridges(phase):
    for key, (bridge, subnet) in NETWORKS.items():
        [network] = load(*DOCKER, "network", "inspect", f"steve-vn-{key}")
        require(
            network["Driver"] == "bridge"
            and network["Internal"] is True
            and network["EnableIPv6"] is False
            and network["Options"].get(MODE) == "isolated"
            and network["Options"].get(BRIDGE) == bridge
            and network["Labels"].get("com.docker.compose.project") == "steve-vn"
            and [item["Subnet"] for item in network["IPAM"]["Config"]] == [subnet],
            f"unexpected Docker configuration for {bridge}",
        )
        addresses = bridge_addresses(bridge)
        if phase == "stopped":
            require(
                all(address.version == 6 and address.is_link_local for address in addresses),
                f"{bridge} has unexpected host-side addresses: {', '.join(map(str, addresses))}",
            )
            # Linux can generate a link-local address when the first veth gets carrier.
            setting = Path(f"/proc/sys/net/ipv6/conf/{bridge}/disable_ipv6")
            if setting.exists() and setting.read_text().strip() != "1":
                try:
                    setting.write_text("1\n")
                except PermissionError:
                    raise SystemExit(f"Run preflight or start with sudo to disable IPv6 on {bridge}.")
            addresses = bridge_addresses(bridge)
        require(not addresses, f"{bridge} has host-side addresses: {', '.join(map(str, addresses))}")
        print(f"PASS {bridge}: internal, isolated, no host bridge address ({subnet})")


def check_containers(phase, ids):
    containers = load(*DOCKER, "inspect", *ids)
    found = set()
    for container in containers:
        labels = container["Config"]["Labels"]
        service = labels["com.docker.compose.service"]
        require(labels.get("com.docker.compose.project") == "steve-vn", "unexpected project container")
        require(service in ENDPOINTS and service not in found, f"unexpected container for {service}")
        found.add(service)
        actual = container["HostConfig"]
        require(
            not actual.get("PortBindings")
            and not actual.get("PublishAllPorts")
            and not actual.get("Privileged")
            and actual["NetworkMode"] in {f"steve-vn-{key}" for key in ENDPOINTS[service]},
            f"unexpected network or port bindings for {service}",
        )
        require(container["State"]["Running"] == (phase == "running"), f"{service} is in the wrong state")
        if phase == "running":
            actual_ports = container["NetworkSettings"]["Ports"] or {}
            require(not any(actual_ports.values()), f"{service} has a published port")
            attached = {
                name: settings["IPAddress"]
                for name, settings in container["NetworkSettings"]["Networks"].items()
            }
            expected = {f"steve-vn-{key}": address for key, address in ENDPOINTS[service].items()}
            require(attached == expected, f"unexpected active endpoints on {service}")
    require(found == set(ENDPOINTS), "expected one container per service")


if __name__ == "__main__":
    phase, *ids = sys.argv[1:]
    if phase == "model":
        check_model(json.load(sys.stdin))
        check_host_routes()
    elif phase in {"stopped", "running"}:
        require(len(ids) == 3, "expected exactly three Compose containers")
        check_host_routes()
        check_containers(phase, ids)
        check_bridges(phase)
    else:
        raise SystemExit(f"Unknown verification phase: {phase}")
