"""Unprivileged access to a fresh snapshot of fixed local Docker network metadata."""
import hashlib
import json
import os
import select
import subprocess
import tempfile

import docker_snapshot

READ = "SUBNETONE_INVENTORY_READ_FD"
WRITE = "SUBNETONE_INVENTORY_WRITE_FD"
SUDO = "/usr/bin/sudo"
PYTHON = "/usr/bin/python3"


def fixed_command():
    # Read the helper source from the pinned package, then use system Python in
    # isolated mode. Root never imports Python modules from operator-owned paths.
    origin = docker_snapshot.__spec__.origin
    data = docker_snapshot.__loader__.get_data(origin)
    if hashlib.sha256(data).hexdigest() != "6c470e1b4f5d45aef8579a36b27cf49fe7bee008578dc397db944b9947ea905d":
        raise ValueError("Privileged snapshot helper differs from its audited source")
    source = data.decode("utf-8")
    return [PYTHON, "-I", "-S", "-B", "-c", source]


def receive(fd):
    from time import monotonic
    deadline = monotonic() + 45
    data = bytearray()
    while len(data) < docker_snapshot.MAX_RESPONSE:
        timeout = deadline - monotonic()
        if timeout <= 0 or not select.select([fd], [], [], timeout)[0]:
            raise TimeoutError("Authorised Docker inventory helper did not respond")
        part = os.read(fd, 65536)
        if not part:
            raise ValueError("Authorised Docker inventory helper closed its channel")
        data.extend(part)
        if data.endswith(b"\n"):
            return json.loads(data)
    raise ValueError("Authorised Docker inventory response exceeds the size limit")


def channel_fds():
    if READ not in os.environ and WRITE not in os.environ:
        return ()
    return int(os.environ[READ]), int(os.environ[WRITE])


def start_channel(log):
    # Fast path requires no authorisation. A rootless socket is always inspected
    # directly by its own user.
    try:
        docker_snapshot.networks(docker_snapshot.SYSTEM_SOCKET, 0)
        return None
    except FileNotFoundError:
        return None
    except PermissionError:
        pass
    with tempfile.TemporaryFile() as diagnostic:
        for flags in (["-n"], []):
            if not flags:
                try:
                    with open("/dev/tty", "rb"):
                        pass
                except OSError as exc:
                    raise PermissionError("Start from a terminal to authorise read-only Docker network inventory once") from exc
                print("Ubuntu authorisation is needed once for read-only Docker network inventory.", flush=True)
            diagnostic.seek(0)
            diagnostic.truncate()
            proc = subprocess.Popen([SUDO, *flags, "--", *fixed_command()], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=diagnostic, bufsize=0, cwd="/")
            try:
                rc = proc.wait(timeout=120)
            except BaseException:
                proc.kill()
                proc.wait()
                proc.stdin.close()
                proc.stdout.close()
                raise
            if rc == 0:
                try:
                    if receive(proc.stdout.fileno()) != {"ready": True}:
                        raise ValueError("Unexpected Docker inventory authorisation handshake")
                    return proc
                except BaseException:
                    proc.stdin.close()
                    proc.stdout.close()
                    raise
            proc.stdin.close()
            proc.stdout.close()
            diagnostic.seek(0)
            reason = diagnostic.read(2000).decode(errors="replace").strip()
            print(f"Docker inventory authorisation exited {rc}: {reason}", file=log, flush=True)
        raise PermissionError("Docker network inventory authorisation failed; see the startup log")


def snapshot(path, owner):
    try:
        fds = channel_fds() if path == docker_snapshot.SYSTEM_SOCKET else ()
        if fds:
            reader, writer = fds
            os.write(writer, b"SNAPSHOT\n")
            response = receive(reader)
            if "networks" not in response:
                raise ValueError(response.get("error", "Missing Docker networks response"))
            return response["networks"], "authorised fixed helper"
        return docker_snapshot.networks(path, owner), "operator socket"
    except PermissionError:
        if path != docker_snapshot.SYSTEM_SOCKET:
            raise
        # Ordinary pair/run/preflight invocations can use an already authorised
        # noninteractive sudo command. An unattended worker never prompts.
        proc = subprocess.run([SUDO, "-n", "--", *fixed_command(), "once"], cwd="/",
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        if proc.returncode:
            raise PermissionError("System Docker inventory requires authorisation; use start-pair from a terminal")
        return json.loads(proc.stdout)["networks"], "noninteractive sudo"
