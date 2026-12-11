#!/usr/bin/env python3
"""Rehearse and grade SubNetZero diagnosis in shared traces with distractors."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

sys.dont_write_bytecode = True
import collect_db
from tools import admit, assemble, pack, verify_dns

KIT = Path(__file__).resolve().parent
labtools = collect_db.labtools
FAULTS = ("database stopped", "policy denial", "query timeout", "name-resolution failure")
HEALTHY = "healthy"
UNKNOWN = "insufficient evidence"
BALANCE = Counter({**dict.fromkeys(FAULTS, 2), HEALTHY: 1, UNKNOWN: 3})
CONTROLS = {"remove": "policy denial", "late": "name-resolution failure", "conflict": "query timeout"}
SHARED_FILES = {"shared.pcap", "observations.json", "logs.json"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def inventory(root):
    return sorted(path for path in root.rglob("*") if path.is_file()
                  and "vn-lab" not in path.relative_to(root).parts)


def seal(root, name, paths):
    manifest = root / name
    manifest.write_text("".join(f"{digest(path)}  {path.relative_to(root)}\n" for path in sorted(paths)
                                if path != manifest))
    subprocess.run(("sha256sum", "--quiet", "-c", name), cwd=root, check=True)
    return digest(manifest)


def archive_identity(path):
    manifest = (KIT / "KIT-SHA256SUMS").read_bytes()
    with ZipFile(path) as archive:
        require(archive.read(f"{KIT.name}/KIT-SHA256SUMS") == manifest, "Archive differs from extracted kit")
        for entry in manifest.decode("ascii").splitlines():
            checksum, filename = entry.split("  ", 1)
            require(hashlib.sha256(archive.read(f"{KIT.name}/{filename}")).hexdigest() == checksum,
                    f"Archive member differs from extracted kit: {filename}")
    return digest(path)


def plan_for_existing(raw):
    key = read(raw / "private" / "answer-key.json")
    selected = {label: next(name for name, row in key.items() if row["expected"] == label)
                for label in (*FAULTS, HEALTHY)}
    samples = [{"source": name, "fixture": label, "expected": label} for label, name in selected.items()]
    samples.extend({"source": selected[label], "fixture": label, "expected": UNKNOWN, "control": control}
                   for control, label in CONTROLS.items())
    return shuffle(samples, fresh=False)


def plan_for_fresh():
    samples = [{"fixture": label, "expected": label} for label in (*FAULTS, *FAULTS, HEALTHY)]
    samples.extend({"fixture": label, "expected": UNKNOWN, "control": control}
                   for control, label in CONTROLS.items())
    return shuffle(samples, fresh=True)


def shuffle(samples, fresh):
    secrets.SystemRandom().shuffle(samples)
    plan = {f"case-{index:02}": item for index, item in enumerate(samples, 1)}
    if fresh:
        for name, item in plan.items():
            item["source"] = name
    return plan


def commit(directory, plan):
    directory.mkdir()
    path = directory / "answer-key.json"
    dump(path, plan)
    checksum = digest(path)
    (directory / "ANSWER-KEY-SHA256").write_text(f"{checksum}  answer-key.json\n")
    return path, checksum


def learner_inputs(raw, directory, plan):
    directory.mkdir()
    fixture = {}
    rubric = {}
    for row in plan.values():
        original, label = row["source"], row["fixture"]
        if original not in fixture:
            result = directory / original
            rubric[original] = pack._build_case(raw, original, label, result)
            fixture[original] = result
    return fixture, rubric


def first_signal(rubric, text):
    group = next((group for group in rubric["requirements"] if text in group["label"]), None)
    require(group is not None, f"Missing case evidence for controlled mutation: {text}")
    return int(group["any_of"][0].split(":")[1])


def mutation(row, rubric, stopped):
    control = row.get("control")
    if control == "remove":
        return {"kind": "remove", "packet": first_signal(rubric, "28000")}
    if control == "late":
        return {"kind": "late", "packet": first_signal(rubric, "NXDOMAIN")}
    if control == "conflict":
        return {"kind": "conflict", "log": (stopped / "service.log").read_text().splitlines()[0]}
    return None


def map_reference(label, mapping):
    category, ordinal = label.split(":")
    table = mapping["target_packets"] if category == "packet" else mapping["target_logs"]
    return f"{category}:{table[int(ordinal)]}"


def expected_references(target, rubric, mapping, control):
    if control:
        metadata = read(target / "observations.json")
        packets = verify_dns.decode_pcap(target / "capture.pcap")
        return [[map_reference(f"packet:{verify_dns.http_response(packets, key, metadata[key])[1]}", mapping)]
                for key in ("health", "items")]
    return [[map_reference(ref, mapping) for ref in group["any_of"]] for group in rubric["requirements"]]


def build_shared(raw, work, plan):
    fixtures, rubric = learner_inputs(raw, work / "private" / "fixtures", plan)
    healthy = next(fixtures[row["source"]] for row in plan.values() if row["fixture"] == HEALTHY)
    stopped = next(fixtures[row["source"]] for row in plan.values() if row["fixture"] == "database stopped")
    evidence = work / "shared-cases"
    evidence.mkdir()
    proof = {}
    for name, row in plan.items():
        original = row["source"]
        neighbor = next(fixtures[item["source"]] for item in plan.values()
                        if item["fixture"] == ("name-resolution failure"
                                               if row["fixture"] == "policy denial" else "policy denial"))
        control = mutation(row, rubric[original], stopped)
        case = evidence / name
        case.mkdir()
        mapping = assemble.assemble(fixtures[original], neighbor, healthy, case, control)
        require({path.name for path in case.iterdir()} == SHARED_FILES, f"{name}: unexpected reviewer files")
        require(mapping["overlap_packets"] > 0 and mapping["adjacent_packets"] > 0,
                f"{name}: shared trace lacks live overlap or an adjacent request")
        allowed = [f"packet:{number}" for number in mapping["target_packets"].values()]
        allowed.extend(f"log:{number}" for number in mapping["target_logs"].values())
        if mapping.get("conflict_log_index"):
            allowed.append(f'log:{mapping["conflict_log_index"]}')
        proof[name] = {
            "required_references": expected_references(fixtures[original], rubric[original], mapping, control),
            "allowed_references": allowed,
            "overlapping_neighbor_packets": mapping["overlap_packets"],
            "adjacent_target_lane_packets": mapping["adjacent_packets"],
        }
    dump(work / "private" / "reference-key.json", proof)
    return evidence


def review(work, evidence, key, commitment, inject_review_failure=False):
    expected_files = sorted(path for case in evidence.iterdir() for path in case.iterdir())
    evidence_hash = seal(work, "REVIEW-SHA256SUMS", expected_files)
    reference_key = work / "private" / "reference-key.json"
    reference_hash = digest(reference_key)
    with tempfile.TemporaryDirectory(prefix="review-only-", dir=work) as directory:
        staged = Path(directory) / "cases"
        shutil.copytree(evidence, staged)
        completed = subprocess.run(
            (sys.executable, "-B", str(KIT / "tools/reviewer.py"), str(staged)),
            cwd=staged, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=True,
        )
        require(all(digest(staged / path.relative_to(evidence)) == digest(path) for path in expected_files),
                "Reviewer input changed during classification")
    output = work / "verdicts.json"
    if inject_review_failure:
        dump(work / "original-verdicts.json", json.loads(completed.stdout))
        verdicts = json.loads(completed.stdout)
        packet = next(frame.number for frame in verify_dns.decode_pcap(evidence / "case-01/shared.pcap")
                      if frame.source[0].startswith("172.29.") or frame.source[0] == "127.0.0.2")
        verdicts["case-01"]["references"].append(f"packet:{packet}")
        dump(output, verdicts)
    else:
        output.write_text(completed.stdout)
    verdicts = read(output)
    require(digest(key) == commitment, "Blinded answer key changed before scoring")
    require(digest(reference_key) == reference_hash, "Expected evidence references changed during review")
    require(digest(work / "REVIEW-SHA256SUMS") == evidence_hash, "Review manifest changed during review")
    subprocess.run(("sha256sum", "--quiet", "-c", "REVIEW-SHA256SUMS"), cwd=work, check=True)
    dump(work / "verdict-binding.json", {
        "review_manifest_sha256": evidence_hash, "verdicts_sha256": digest(output),
        "reference_key_sha256": reference_hash,
        "committed_plan_sha256": commitment, "recorded_at": datetime.now(timezone.utc).isoformat(),
    })

    # Open scoring material only after the review process returns and its output is sealed.
    expected = read(key)
    references = read(reference_key)
    require(set(verdicts) == set(expected), "Reviewer must return one verdict per numbered case")
    decisions = {}
    for name in expected:
        case = verdicts[name]
        requirements = references[name]
        refs = set(case["references"])
        ok = (case["verdict"] == expected[name]["expected"] and bool(case.get("reason"))
              and refs.issubset(requirements["allowed_references"])
              and all(refs.intersection(group) for group in requirements["required_references"]))
        decisions[name] = {"pass": ok, "expected": expected[name]["expected"], "verdict": case["verdict"],
                           "references": case["references"], "control": expected[name].get("control"),
                           "attribution": {key: requirements[key] for key in
                                           ("overlapping_neighbor_packets", "adjacent_target_lane_packets")}}
    score = sum(row["pass"] for row in decisions.values())
    dump(work / "result.json", {"score": score, "cases": len(expected), "decisions": decisions})
    failed = [name for name, row in decisions.items() if not row["pass"]]
    if failed:
        raise ValueError(f"{work.name} scored {score}/{len(expected)}; first failed evidence check: {failed[0]}")
    return score


def offline(prior, work):
    accepted = admit.admit(prior)
    plan = plan_for_existing(prior)
    work.mkdir()
    key, commitment = commit(work / "private", plan)
    evidence = build_shared(prior, work, plan)
    require(review(work, evidence, key, commitment) == 8, "Offline rehearsal did not score 8/8")
    require(admit.admit(prior) == accepted, "Accepted source changed during the rehearsal")
    dump(work / "accepted-receipt.json", {"source": str(prior), "accepted_manifest_sha256": accepted})
    print("PASS shared-trace rehearsal: five intact diagnoses and three abstentions", flush=True)


def live(work, prepare, kit_digest, inject_review_failure=False):
    require(all(shutil.which(command) for command in ("docker", "sudo")), "Fresh replay requires Ubuntu with Docker and sudo")
    system = platform.freedesktop_os_release()
    require(system.get("ID") == "ubuntu", "Fresh replay requires Ubuntu")
    work.mkdir()
    labtools.confirm_down()
    if prepare:
        with tempfile.TemporaryDirectory(prefix="prepare-", dir=work) as temporary:
            lab = labtools.stage_lab(KIT / "vn-lab", Path(temporary))
            labtools.lab_command(lab, "prepare", work / "prepare.log")
    images = json.loads(labtools.output(*labtools.DOCKER, "image", "inspect", "steve-vn-tools:1", "postgres:17-alpine"))
    require(len(images) == 2 and all(re.fullmatch(r"sha256:[0-9a-f]{64}", image["Id"]) for image in images),
            "Cannot record the two tested image IDs")
    receipt = {"kit_sha256": kit_digest, "os": system, "host": platform.node(), "kernel": platform.release(),
               "docker": labtools.output(*labtools.DOCKER, "version", "--format", "{{.Server.Version}}"),
               "compose": labtools.output(*labtools.DOCKER, "compose", "version"),
               "images": [{"id": image["Id"], "tags": image["RepoTags"]} for image in images],
               "started_at": datetime.now(timezone.utc).isoformat()}
    dump(work / "provenance.json", receipt)
    plan = plan_for_fresh()
    require(Counter(row["expected"] for row in plan.values()) == BALANCE, "Fresh case allocation differs")
    key, commitment = commit(work / "private", plan)
    raw = work / "private" / "raw"
    raw.mkdir()
    print("Collecting twelve fresh histories in the isolated lab", flush=True)
    log = work / "private" / "collection.log"
    with log.open("xb") as stream:
        collected = subprocess.run((sys.executable, "-B", str(KIT / "collect.py"), str(raw), str(key)),
                                   stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    if collected.returncode:
        failures = [line for line in log.read_text(errors="replace").splitlines() if line.startswith("FAIL:")]
        details = failures[0] if failures else f"Collection exited with status {collected.returncode}"
        raise ValueError(f"{details} (collection log {log})")
    recorded = read(raw / "collection-receipt.json")
    require(recorded["completed_cases"] == list(plan) and recorded["teardown"] == "verified",
            "Fresh collection receipt does not confirm all cases and teardown")
    evidence = build_shared(raw, work, plan)
    require(review(work, evidence, key, commitment, inject_review_failure) == 12, "Fresh blinded review did not score 12/12")
    labtools.confirm_down()
    dump(work / "provenance.json", {**receipt, **recorded})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True, help="exact ZIP used to extract the reviewed kit")
    parser.add_argument("--prior", type=Path, required=True, help="the accepted four-fault 10/10 evidence")
    parser.add_argument("--prepare", action="store_true", help="build and pull the two qualified images")
    args = parser.parse_args()
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ.pop("COMPOSE_PROFILES", None)
    work = None
    sealed = False
    try:
        subprocess.run(("sha256sum", "--quiet", "-c", "KIT-SHA256SUMS"), cwd=KIT, check=True)
        kit_digest = archive_identity(args.archive.resolve())
        work = Path(tempfile.mkdtemp(prefix="subnetzero-shared-", dir=Path.home())).resolve()
        print(f"Evidence directory: {work}", flush=True)
        offline(args.prior.resolve(), work / "offline-rehearsal")
        live(work / "fresh-replay", args.prepare, kit_digest)
        seal(work, "SHA256SUMS", inventory(work))
        sealed = True
        print(f"SHARED TRACE REPLAY PASS · 12/12\nEvidence: {work}", flush=True)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"FAIL: {error}" + (f"\nEvidence: {work}" if work else "")) from None
    finally:
        if not sealed and work and inventory(work):
            seal(work, "SHA256SUMS", inventory(work))


if __name__ == "__main__":
    main()
