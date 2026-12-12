# SubNetTwo paired preflight

Start on the qualified Ubuntu operator host. This reads existing host inventory and writes a single preflight receipt. It does not reserve resources, start an instance or change network configuration. If host Docker inventory requires authorisation, the existing RC3 helper may prompt once to read it.

The two sample configurations are editable copies. Use distinct lab IDs, run IDs, private IPv4 DMZ and backend CIDRs, and evidence paths. Evidence paths resolve under the specified root and may not exist yet. The host budget is 4 vCPUs, 8 GiB available RAM and 48 GiB free on Multipass storage for the pair. Python 3.12+, Ubuntu, Multipass QEMU, nested KVM and the RC3 host prerequisites apply.

From the extracted operator directory:

```bash
sha256sum --strict -c SHA256SUMS &&
python3 -IB subnettwo-preflight.pyz instance-a.json instance-b.json \
  --evidence-root "$PWD/live-evidence" --receipt "$PWD/SubNetTwo-Paired-Preflight-Receipt.json"
```

Return the JSON receipt for PASS or BLOCKED. A PASS is an inventory snapshot and configuration check. Live concurrency, teardown and second-host portability are separate acceptance results.

To rebuild the operator ZIP from the source bundle, check out the pinned branch from that bundle and run `python3 subnettwo/build_preflight.py SubNetTwo-Paired-Preflight.zip`.
