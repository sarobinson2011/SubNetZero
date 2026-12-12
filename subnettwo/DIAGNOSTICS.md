# SubNetTwo paired diagnostic qualification

Private • 12 December 2026 • same physical Ubuntu host

Accepted paired preflight SHA-256 8c6242eb9adb66742a4dd62ada0b41a5a34d44df22a09f91e15c427e39ba4a82.
Carry forward same-host overlap from d29b231d5bf20f02e272fad093dfffed2a9f298c and return digest 1174d5a71b92922485c5fa0573b30a962831263f7e268e1404ea0388bd9663e2.
The second physical Ubuntu portability gate remains open.

## Frozen acceptance

1. Check the accepted configuration lineage, host capacity and inventory. Require distinct boots, lab and run identities, owned VMs, networks, non-overlapping addresses and fresh evidence directories. Record source, package and environments.
2. Require overlapping fresh collections. Both guests must reach case 01 with capture active and a successful HTTP items response backed by the database before release. Preserve guest progress and host chronology.
3. Require separate manifests and evidence digests. Each genuine bundle must verify against its own identity. Reject whole-bundle swaps in both directions. Per lab, add a real ineligible neighbouring packet citation to a copy of case 01. Require only that case to fail and preserve the genuine submissions.
4. Require A to finish 12/12 with B still in progress. Hold B inside case 06 after the positive request with capture running. Record progress and boot before and after removing A. Resume after confirming A is absent. B must complete that case and finish 12/12 on the same boot. Verify per-case cleanup, scoped removal and host restoration.
5. After teardown, Formal independently reconstructs all 24 diagnoses, checks the controls, overlap, continuity and restoration and records PASS, FAIL or BLOCKED with an evidence link before comparing with Engineering. Incomplete evidence cannot pass.

The controlled pause tests continuity across removal. It provides no continuous throughput measurement. The operator and host clock are trusted. Digests provide change detection against retained inputs.

## Rebuild and smoke tests

Use the private source checkout. The offline tests use the previous overlap captures with synthetic grading rows. They cannot qualify live diagnoses.

    python3 -B subnettwo/build_diagnostics.py SubNetTwo-Diagnostics.pyz
    python3 -IB subnettwo/test_diagnostics.py SubNetTwo-Diagnostics.pyz SubNetTwo-Live-Overlap-Return.tar.gz
    python3 -IB SubNetTwo-Diagnostics.pyz --help

For offline review, use the pinned executable with review JOB on the original job or verified extracted return. Formal separately checks host chronology, ownership and inventory.
