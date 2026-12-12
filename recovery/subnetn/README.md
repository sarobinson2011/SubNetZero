# SubNetN 0.1.0 private recovery

From the root of the private subnetn/v0.1.0 snapshot with Git and Python 3.12, run
`python3 -IB recovery/subnetn/verify.py`. The immutable build commit is in pins.json.
The snapshot commit preserves the family workflow and differs from the build commit.
For earlier recovery/verify.py use the original family/samehost-v0.1.0 checkout.

To retain a build, clone into a fresh directory and follow subnetn/RUNBOOK.md.

```
git clone -b subnetn/v0.1.0 "$PWD/recovery/subnetn/SubNetN-source.bundle" restored
cd restored
python3 -IB subnetn/build.py ../SubNetN-0.1.0-rc2.zip
```

Compare against the separate acceptance record before use. The operator package retains its original candidate filename. Evidence is held separately. The graduation profile uses three slots and two concurrent residents on a single machine.
