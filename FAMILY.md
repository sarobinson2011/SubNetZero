# Private SubNet family recovery

Use `family/samehost-v0.1.0` for recovery. The root README and RELEASE.json describe SubNetZero only. The baseline remains on `main` and at `v0.0.0` (`ed3fa8c`). RC3 is a candidate. SameHost v0.1.0 names the private ZIP. Neither creates a new Git tag.

| Component | Original commit | Source |
|---|---|---|
| SubNetZero v0.0.0 | `ed3fa8c` | `source/`, `runtime/`, root builder |
| SubNetOne RC3 | `4b5a382` | `subnetone/` |
| SubNetTwo paired preflight | `48be1a3` | `subnettwo/README.md` |
| SubNetTwo overlap recovery | `d29b231` | `subnettwo/live_overlap.py` |
| SubNetTwo SameHost v0.1.0 | `dd4c03b` | `subnettwo/DIAGNOSTICS.md` |

## Check the checkout offline

From this branch's root on Linux with Git and Python 3.12, run the following command.

```sh
python3 -IB recovery/verify.py
```

The check verifies the bundle in an empty repository, restores the original history, checks both configurations and the original files, then rebuilds the executable in a temporary directory. Success ends with `PASS` and SHA-256 `2a63fdd92b9d048c5efb229d4f7151aa9cc6edf46e9f5d13aa9e4aa1dc8a2ab7`. To check any separately retained ZIP, append its path using its original filename. [The pins](recovery/pins.json) list all three ZIPs, source commits and input digests.

## Keep a restored checkout

The builder embeds HEAD. The family branch has its own commit, so use the original bundle to rebuild the accepted bytes. Choose unused paths.

```sh
git clone -b subnettwo/diagnostics ./recovery/SubNetTwo-Diagnostics-source.bundle ../original &&
test "$(git -C ../original rev-parse HEAD)" = dd4c03b50fd1f50bc1090ea11664d14c1eb6ff17 &&
python3 -B ../original/subnettwo/build_diagnostics.py ../SubNetTwo-Diagnostics.pyz
```

## Configuration and evidence

Keep both tracked `subnettwo/instance-*.json` examples byte-identical. The accepted preflight receipt holds the effective configurations. The launcher changes only the evidence path for a fresh job. Keep local settings, credentials, inventory, logs, captures and returns outside Git. Use copies for experiments and obtain fresh preflight and acceptance evidence for changed configurations.

The private SameHost ZIP contains the receipt, return, independent decision and offline replay tools. Keep it separately. Source recovery alone cannot replay the evidence. The accepted result covers controlled continuity on one Ubuntu host. Second-host portability and sustained throughput during teardown remain untested.

## Future work

Keep this branch as a recovery checkpoint. Start new work on a separate branch from the restored source commit. Record the exact source, build inputs, release digest and qualification scope for each version. Review proposed configuration changes independently before accepting new live evidence. Leave the original release, tag and default branch intact. The ignore rules reduce accidental additions. Review staged files before every push.
