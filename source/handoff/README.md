# SubNetZero handoff rehearsal

Use a supported Ubuntu host with Python 3.12 or later, unzip, sha256sum and a working Multipass installation for your user. The live run may fetch the Ubuntu image and build the qualified Docker images inside the disposable guests. Run as your normal host user.

After checking the ZIP against its published SHA-256, extract it into a new directory under your home directory and launch:

```bash
python3 -B /path/to/SubNetZero-Handoff/run.py </dev/null
```

The wrapper checks the bundled appliance ZIP against the qualified v3 digest and runs it from a fresh extraction. Three disposable guests run in sequence. The wrapper checks their names against the final Multipass inventory.

The wrapper then runs a separate offline verifier with an empty executable search path. This verifier checks the appliance archive and independently compares reconstructed verdicts and decisive references against the receipt. It uses the packet and log classifier from the pinned appliance kit. The altered capture, missing receipt and truncated archive each have to fail for the expected reason.

A successful run prints `SUBNETZERO HANDOFF BATCH PASS · 3/3`, a single evidence path under your home directory and its SHA-256. The archive contains `receipt.json`, `SHA256SUMS`, the inner appliance archive, the final host inventory, the offline review and the rejection-control outcomes. A failed run exits non-zero and records the first failing stage and any available logs.

For standalone offline review of the live result, verify the outer archive SHA-256 and copy out the inner appliance archive. With this kit extracted, run:

```bash
tar -xOf OUTER-EVIDENCE.tar.gz appliance-evidence.tar.gz > appliance-evidence.tar.gz
python3 -B /path/to/SubNetZero-Handoff/review.py appliance-evidence.tar.gz
```

The review reports the 12/12 score, the deliberate 11/12 outcome with the rejected packet citation, and the VM names from the appliance receipt. The verified outer bundle also contains the recorded final Multipass inventory. Second-host qualification requires a fresh live run on a separate Ubuntu host.
