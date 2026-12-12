# Planning, audit and development

Use Python 3.12 with no external Python packages. Build inputs come from a pinned Git tree. manifest.json records the exact source and runtime module hashes. SHA256SUMS includes every distributed payload except itself. The operator ZIP is deterministic. Guest image aliases and Ubuntu and Docker repositories are live dependencies. Guest provisioning logs and diagnostic provenance capture runtime versions and image IDs. These remote services can change. This is no claim of identical VM images. The host observation records OS, tool versions, virtualisation and storage. See pins.json for the starting checkpoint and matrix digest.

## Dry planning

The default mode in a request is simultaneous. N ranges from 2 through 8. These are software bounds. Every example uses a fictional inventory and paths.

    python3 -IB SubNetN.pyz plan examples/graduation.json --inventory examples/inventory.json
    python3 -IB SubNetN.pyz plan examples/simultaneous-8.json --inventory examples/inventory.json

Use schema.json and examples/template.json for a new application. Select a canonical private pool, fresh lowercase cohort ID and absolute job_root under an existing owner-private 0700 directory. The allocator needs two free /24s per slot. Offline distractors use separate synthetic addresses and never join a network. Inspect exclusions, predicted ceiling and resource arithmetic. Identical inputs and inventory produce the same topology digest. The timestamp and job UUID distinguish receipts.

For a manually separated live plan and run, use a new request file outside the package. Use the exact job_root from that request. Do not run these in addition to start. The current commission authorises graduation only.

    python3 -IB SubNetN.pyz plan "$REQUEST"
    python3 -IB SubNetN.pyz run "$JOB"

Live planning writes an immutable reservation in ~/.local/state/subnetn/cohorts, a plan, environment and status. The worker rechecks admission against live inventory under the same operator-wide lock used by SubNetTwo. Stale plans and changed inputs are refused. Keep previous reservations. Controls do not alter the original evidence.

## Evidence map

Use the frozen N-MATRIX.md. The cohort index binds all exported member hashes. Host chronology is in events.jsonl and observations in host.json, ownership.jsonl, inventories/, admission.json and cleanup.json. Each slots/NN directory contains its own guest archive, manifest, sealed reference copy, blind submission and logs. Relative paths in the return remain valid after relocation. The original job_root is retained solely for plan lineage during replay. To avoid outcome leakage give independent Formal the external pins, source, plan, events, observations, slot inputs and manifests first. Withhold summary scores, status result, controls and review conclusions until the independent verdict is committed. Retain the entire archive unchanged.

## Reproduce offline

From a fresh directory containing the separately retained SubNetN-source.bundle, verify its detached digest before using it.

    git clone -q -b subnetn/v0.1.0 ./SubNetN-source.bundle source
    git -C source fsck --full --strict
    python3 -IB source/subnetn/build.py rebuilt.zip
    cmp rebuilt.zip SubNetN-0.1.0-rc2.zip

Supply the absolute path to a freshly extracted SubNetN.pyz as APP. Run only the tests in the new subdirectory. They simulate the operator and use synthetic fixtures.

    for test in source/subnetn/test_*.py; do python3 -IB "$test" "$APP" || exit 1; done

## Changes since SameHost

The new subdirectory leaves the accepted SubNetTwo entry points intact. It introduces a deterministic planner, explicit three-slot admission, a final-case barrier for the departing guest, controlled replacement with a survivor in case 06, per-slot ownership records and separate offline and host verifiers. The previous A/B pins remain regression inputs. No wider live support is implied by fixtures.
