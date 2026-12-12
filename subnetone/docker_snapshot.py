"""Fixed local Docker network inspection. The privileged entry accepts only SNAPSHOT."""
import http.client
import json
import os
import signal
import socket
import stat
import struct
import sys

SYSTEM_SOCKET = "/run/docker.sock"
MAX_RESPONSE = 16 * 1024 * 1024
LIFETIME_SECONDS = 12 * 60 * 60


def networks(socket_path, owner):
    entry = os.stat(socket_path, follow_symlinks=False)
    if not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != owner:
        raise ValueError(f"Unexpected owner or type for local Docker socket {socket_path}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(30)
        stream.connect(socket_path)
        _, uid, _ = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != owner:
            raise ValueError(f"Unexpected daemon identity for local Docker socket {socket_path}")
        stream.sendall(b"GET /networks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            if response.status != 200:
                raise ValueError(f"Local Docker network inventory returned HTTP {response.status}")
            data = response.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise ValueError("Local Docker network inventory exceeds the size limit")
    rows = json.loads(data)
    if not isinstance(rows, list):
        raise ValueError("Docker networks response is not a list")
    result = []
    for row in rows:
        if not isinstance(row.get("Id"), str) or not row["Id"] or not isinstance(row.get("Name"), str):
            raise ValueError("Malformed Docker network identity")
        configs = row["IPAM"].get("Config") or []
        result.append({"id": row["Id"], "name": row["Name"],
                       "subnets": sorted({cfg["Subnet"] for cfg in configs if cfg.get("Subnet")})})
    return sorted(result, key=lambda row: row["id"])


def reply(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def service():
    # Running through sudo, only pipes supplied at startup survive detachment.
    for fd in (0, 1):
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError("Fixed Docker inventory helper requires anonymous protocol pipes")
    if os.geteuid() != 0:
        raise PermissionError("Docker inventory helper requires authorised root execution")
    # Fail early if the trusted system endpoint is unavailable.
    networks(SYSTEM_SOCKET, 0)
    if os.fork():
        return
    os.setsid()
    os.chdir("/")
    os.umask(0o077)
    signal.alarm(LIFETIME_SECONDS)
    reply({"ready": True})
    while True:
        line = sys.stdin.buffer.readline(10)
        if line != b"SNAPSHOT\n":
            return
        try:
            reply({"networks": networks(SYSTEM_SOCKET, 0)})
        except Exception as error:
            reply({"error": str(error)})


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["once"]:
            reply({"networks": networks(SYSTEM_SOCKET, 0)})
        elif not sys.argv[1:]:
            service()
        else:
            raise ValueError("Unknown inventory instruction")
    except Exception as error:
        print(f"Docker network inventory unavailable: {error}", file=sys.stderr)
        sys.exit(1)
