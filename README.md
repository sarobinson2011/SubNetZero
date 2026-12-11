# SubNetZero v0.0.0

SubNetZero is a private Ubuntu lab for learning network segmentation and diagnosing benign HTTP and PostgreSQL traffic. Version 0 packages the exact launcher used in the accepted clean Ubuntu run on 11 December 2026. A fresh Ubuntu installation on the same physical computer is the portability scope of this release.

## Start here

Save `SubNetZero-v0.0.0.zip` and compare its SHA-256 with the digest supplied with the download. Python 3.12 or later can use the ZIP directly. These examples assume the file is in your current directory.

| Command | What it does |
|---|---|
| `python3 -B SubNetZero-v0.0.0.zip verify` | Checks the release manifest and compares all editable files with the contents of the frozen launcher, handoff and appliance archives. Runs offline. |
| `python3 -B SubNetZero-v0.0.0.zip review` | On Steve's machine, checks the recorded SHA-256 of the accepted evidence archive in his home directory, opens the nested manifests, and replays the diagnoses offline. |
| `python3 -B SubNetZero-v0.0.0.zip run </dev/null` | Runs the qualified launcher headlessly. It prints one evidence bundle path under your home directory, its SHA-256 and the outcome. |

For another successful run, use `python3 -B SubNetZero-v0.0.0.zip review /path/to/evidence.tar.gz --sha256 DIGEST` with the SHA-256 printed by that run. The reviewer uses temporary files and reads the original archive.

## Live run

Use an Ubuntu host with working Multipass and nested KVM. The launcher requests a fresh Ubuntu 24.04 controller with two vCPUs, 4 GB RAM and a 24 GB virtual disk. It checks the new boot and the guest's access to KVM, then runs three disposable guests in sequence. Provisioning needs outbound access for Ubuntu, Docker and Alpine images or packages. Their upstream tags and package versions can move between runs.

The smoke test checks readiness and isolation and captures a benign request. The rejection test deliberately cites a packet from a neighbouring flow. The full diagnostic collects twelve fresh histories. The reviewer uses packet and log evidence to distinguish a stopped database, a policy denial, a query timeout and a name-resolution failure. Healthy and insufficient-evidence cases are also scored. The host verifies VM cleanup, retrieves the evidence and rebuilds the diagnostic results after teardown.

## Lab and captures

The editable canvas lives in `source/appliance/lab/`. The DMZ uses `172.28.231.0/24` and the backend uses `172.28.232.0/24`. Both Docker bridges are internal and use isolated gateway mode. The configuration publishes zero service ports. The Observer requests the web app on TCP 8080. PostgreSQL admits the app's backend address for the read-only role on TCP 5432. The preflight inspects the stopped containers and bridges before services start.

Inside a prepared Ubuntu guest, the three lifecycle commands from that directory are `bash up.sh`, `bash test.sh` and `bash down.sh`. The scripts use native Docker Engine and non-interactive sudo. The blue capture profile writes the PCAP, service logs and status under `./output/run.*/`. Its defaults are 15 seconds and 512 packets in `.env.example`.

To open the smoke-test PCAP from the accepted archive on `operator`, replay the archive with `review` above and run the following in Bash. It extracts the capture into a fresh directory and prints its path.

```bash
(
  set -e
  vn_dir=$(mktemp -d "$HOME/subnetzero-pcap.XXXXXXXX")
  cd "$vn_dir"
  tar -xzf "$HOME/subnetzero-one-machine-685ec4e2ea2b-evidence.tar.gz" handoff-evidence.tar.gz
  tar -xzf handoff-evidence.tar.gz appliance-evidence.tar.gz
  tar --wildcards -xzf appliance-evidence.tar.gz 'cases/normal/output/run.*/capture.pcap'
  find "$vn_dir/cases/normal" -name capture.pcap -print
)
```

In Wireshark, filter on `tcp.port == 8080` for HTTP or `tcp.port == 5432` for PostgreSQL. Select an opening SYN and follow its TCP stream to see the handshake and application traffic.

## Qualification and source

`RELEASE.json` records the two operator-reported live evidence digests. The direct handoff passed 3/3. The subsequent clean Ubuntu run passed 3/3, reconstructed 12/12 diagnoses and rejected the deliberately wrong `case-01 packet:57` citation. The changed capture, missing receipt and truncated archive each triggered the expected failure. Steve retains the raw PCAPs and logs in the evidence archives on `operator`.

The release includes the qualified runtime under `runtime/`, its editable source under `source/`, and a portable Git history in `source.bundle`. `SOURCE.json` identifies the annotated tag and commit. The source copies correspond byte for byte to the files inside each qualified package. Edits to these copies can be developed separately from the frozen executable.

From a freshly extracted release directory, these commands recover the checkout, confirm its tag and rebuild the ZIP.

```bash
git clone --quiet ./source.bundle subnetzero-source
git -C subnetzero-source describe --tags --exact-match HEAD
python3 subnetzero-source/build_release.py SubNetZero-v0.0.0.zip
```
