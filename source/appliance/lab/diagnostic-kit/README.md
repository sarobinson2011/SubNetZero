# SubNetZero · Shared-trace replay

This kit tests automated incident diagnosis with overlapping traffic from a neighbouring lab instance and an adjacent request on the target lane. The shared PCAPs are assembled offline from captures. The neighbouring instance has distinct IPv4 addresses and an aligned clock in the derived trace. The diagram-free evidence records retain the case's HTTP windows and the originating service address for each log. The review process receives only numbered shared captures, observations and logs.

The rehearsal checks five intact diagnoses from accepted evidence and three abstention controls. The controls remove a database rejection packet, move a DNS response outside the target request, and put a conflicting target PostgreSQL stop event next to a wire-proven query timeout. The fresh gate collects twelve separate isolated lab histories. Verdicts and citation groups are sealed before the expected results are used to score them.

Run on the qualified Ubuntu host with Docker Engine and Compose v2. Give the path to the accepted four-fault 10/10 run. Authorise sudo once before starting. All reviewer inputs stay in the command's files.

```bash
sudo -v
python3 run.py --archive /path/to/SubNetZero-Shared.zip \
  --prior /path/to/accepted/subnetzero-four-fault-evidence </dev/null
```

Add `--prepare` only when the qualified images need to be built or pulled. The command stops on the first error and preserves the first failing check and partial evidence. The runner performs no browser actions.

The result line is `SHARED TRACE REPLAY PASS · 12/12`. The single evidence directory contains the offline rehearsal, fresh collection, replay provenance, derived shared traces, verdicts, attribution evidence and `SHA256SUMS`. Verify the bundle with `sha256sum -c SHA256SUMS` from its root.
