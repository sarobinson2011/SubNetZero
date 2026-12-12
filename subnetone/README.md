# SubNetOne single-instance candidate

Use Ubuntu 24.04 with Python 3.12+, Multipass QEMU, enabled nested KVM, iproute2 and coreutils. The controller requests 2 vCPU, 4 GiB memory and 24 GiB disk. Its fresh Ubuntu 24.04 guest installs Multipass and runs the pinned SubNetZero exercise headlessly. Image and snap downloads need normal outbound access. The sealed package records the version of its source and its baseline. Each run records the host environment, controller details and nested evidence.

## Operation

Verify the published archive digest externally before invoking it. Use the exact filename across launch and replay. An authenticated download command and the actual digest accompany this build. The commands below use the shell variables PACKAGE and SHA for those values.

```bash
python3 -IB "$PACKAGE" --sha256 "$SHA" check
JOB=$(mktemp -d "$HOME/subnetone-rc3.XXXXXXXX")
python3 -IB "$PACKAGE" --sha256 "$SHA" start-pair --lab operator-one --run-id first --output "$JOB/pair"
```

Run the command from the ordinary operator’s terminal. The startup may ask for one Ubuntu sudo authorisation if the system Docker socket denies direct access. The fixed helper uses only the local Docker network inventory operation, with anonymous pipes to the pair, and exits on EOF or its lifetime limit. Every preflight and post-teardown snapshot queries the live daemon again. No group membership, configuration, socket mode or user daemon is changed. Direct run, pair and preflight also support existing noninteractive sudo. A denied or failed inventory blocks provisioning.

Once the background PID appears, the terminal can close. The status file is `$JOB/pair.status.json` and the transcript is `$JOB/pair.log`. On completion or an early stop, the runner seals `$JOB/SubNetOne-rc3-return.tar.gz` and its external `.sha256`. Return this single archive. A complete pair contains both run bundles and digests; a preflight stop contains its available observations.

The output parent must exist and the destination must be unused. Each invocation records its observations under its private run directory. Use a fresh output and run ID on retry. The pair command uses the same lab name and appends `-a` and `-b` to the run ID, proceeding to B only after A passes its local post-teardown replay. A failed preflight leaves its findings at `observations/preflight.json` without provisioning. An interrupted launch with unconfirmed ownership retains the named VM for inspection. The runner never issues a host-wide purge.

After both runs, check the pair's SHA256SUMS from its own directory. Each listed relative path is one returnable evidence archive. A reviewer uses a trusted copy of this pinned package after the VM has been removed.

```bash
python3 -IB "$PACKAGE" --sha256 "$SHA" review /path/to/first-a-evidence.tar.gz --digest "$RUN_DIGEST"
```

For one run on a separate physical Ubuntu host, use `run` with an explicit lab, run ID and unused output path. The second host's operator must identify the physical machine independently. The recorded hostname and kernel boot identifier help correlate the receipt. A guest on the first machine supplies same-host evidence. Local runner PASS requires independent Formal review for acceptance.

## Wrong-citation control

The pinned SubNetZero acceptance records packet 57 for its original capture.
For each new run the offline verifier reconstructs an accepted scored verdict,
then requires the recorded rejection trial to add exactly one citation to a
frame outside the target flow. The run receipt records the rejected case,
frame number, reason and capture SHA-256.

## SubNetTwo handover

Lab identity selects the outer controller name. Run identity selects the evidence filename. A fresh ownership token is injected by cloud-init and checked immediately before individual VM deletion. The three nested VMs' generated names and the DMZ/backend namespaces are recorded in their enclosing controller receipt. The fixed Docker bridge names, IP addresses and CIDRs live inside the disposable nested VMs. The package checks host and managed-network ranges before provisioning. Host Multipass, its default network, downloaded images, storage and CPU/RAM remain shared. The development runner serialises invocations per Unix user. A later two-instance test must exercise independent concurrent management, address/resource separation, distinct receipts and survival of one instance during the other’s teardown.

## Rebuild

From the pinned source checkout with the accepted baseline ZIP available:

```bash
python3 -B subnetone/build.py /path/to/SubNetZero-v0.0.0.zip SubNetOne-rc3.zip
```
