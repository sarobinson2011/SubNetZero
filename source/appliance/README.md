# SubNetZero portable diagnostic appliance

Run `python3 appliance.py </dev/null` on the qualified Ubuntu Multipass host. The wrapper runs three fresh Ubuntu guests serially. It executes the accepted headless smoke test, a diagnostic run with a deliberately unsupported neighbour citation and the full 12-case diagnostic replay. The latter two generate fresh isolated lab histories inside their guests.

The wrapper retrieves and verifies evidence before deleting each VM. The host independently rebuilds the diagnostic verdicts from the numbered shared captures and checks them against the sealed citations and committed answer key. It also rejects three altered copies: a changed capture, a neighbour citation and a missing guest teardown receipt. All results are sealed in one archive. If a gate fails, the wrapper stops scheduling fresh VMs and retains collected evidence.

Run `python3 verify.py /path/to/appliance-evidence.tar.gz` from this kit to verify a successful archive offline. Python 3.12 or later is required. The verifier uses the bundled raw-capture reader and requires no Docker or Multipass.
