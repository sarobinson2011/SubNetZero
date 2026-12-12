"""Bounded, guest-only observations after failed startup, before Compose down."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess

DOCKER = ("sudo", "-n", "docker", "--host", "unix:///var/run/docker.sock")
COMPOSE = (*DOCKER, "compose", "-p", "steve-vn", "-f", "docker-compose.yml", "--env-file", "/dev/null")
SENSITIVE = re.compile(r"(?i)password|pgpass|vn-synthetic-|secret|token|authorization|postgres(?:ql)?://|scram-sha-256\$")


def redact(text):
    return "\n".join("[redacted]" if SENSITIVE.search(line) else line for line in text.splitlines())


def run(*command):
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT if command[:len(DOCKER) + 1] == (*DOCKER, "logs")
                            else subprocess.DEVNULL, text=True, errors="replace", timeout=10, check=True)
    return result.stdout


def compose_status():
    text = run(*COMPOSE, "ps", "--all", "--format", "json").strip()
    rows = json.loads(text) if text.startswith("[") else [json.loads(line) for line in text.splitlines()]
    fields = ("ID", "Name", "Image", "Service", "State", "Status", "Health", "ExitCode")
    return [{key: row.get(key) for key in fields} for row in rows]


def db_state(container):
    state = json.loads(run(*DOCKER, "inspect", "--type", "container", "--format", "{{json .State}}", container))
    fields = ("Status", "Running", "ExitCode", "OOMKilled", "Error", "StartedAt", "FinishedAt")
    result = {key: state.get(key) for key in fields}
    health = state.get("Health") or {}
    result["Health"] = {key: health.get(key) for key in ("Status", "FailingStreak")}
    result["Health"]["Log"] = [{key: row.get(key) for key in ("Start", "End", "ExitCode", "Output")}
                               for row in health.get("Log") or []]
    return result


def collect(output):
    report = {"observed_utc": datetime.now(timezone.utc).isoformat(), "errors": {}}

    def observe(key, operation):
        try:
            report[key] = operation()
        except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError) as error:
            # A failed probe must not discard the others or expose raw command output.
            report["errors"][key] = type(error).__name__

    def db_id():
        value = run(*COMPOSE, "ps", "--all", "--quiet", "db").strip()
        if not re.fullmatch(r"[0-9a-f]{12,64}", value):
            raise ValueError("Expected one database container")
        return value

    def postgres_log():
        text = run(*DOCKER, "logs", "--timestamps", "--tail", "200", report["db_id"])
        path = output / "postgres.log"
        path.write_text(redact(text) + "\n")
        return path.name

    observe("compose_ps", compose_status)
    observe("db_id", db_id)
    if "db_id" in report:
        observe("db_state", lambda: db_state(report["db_id"]))
        observe("postgres_log", postgres_log)

    def clean(value):
        if isinstance(value, str):
            return redact(value)
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        return value

    (output / "startup-diagnostics.json").write_text(json.dumps(clean(report), indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    collect(Path("output"))
