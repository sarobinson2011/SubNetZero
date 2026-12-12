# SubNetN 0.1.0-rc2 • private candidate

One local Ubuntu host, isolated synthetic HTTP and PostgreSQL exercises. This candidate targets three distinct slots over time and two resident at once. A completes, B holds case 06 while A is removed, C joins, then B and C finish. A and C never overlap. A controlled pause proves continuity only if its captured evidence passes independent review. No throughput, second-host or three-resident claim follows.

## Operator

Use the normal operator account, Python 3.12, Ubuntu 24.04, cgroup v2, Multipass with QEMU and nested KVM, iproute2 and GNU coreutils. The commissioning host used Multipass 1.17.2. Keep guest package and image downloads available. Verify the operator ZIP against the separately supplied SHA-256 before extracting into a new private directory. From that directory run the following once.

    umask 077
    sha256sum --strict -c SHA256SUMS &&
    python3 -IB SubNetN.pyz start "$PWD" --watch

This explicitly selects graduation with a fresh ID, pool 172.27.224.0/19 and job under the current directory. Start only in a new 0700 directory under your home, outside previous jobs. The interactive terminal may ask once for read-only local Docker inventory authorisation. Never launch the program as root. The detached worker inherits the fixed inventory reader. The watcher prints its PID, progress and final digest. Ctrl+C after launch stops the watcher only. Keep the job and executable in place and the host awake. Allow about a minute for preflight, 15–30 minutes estimated for the exercise and at most 90 minutes for live work plus 10 for cleanup. Offline review and export follow.

The host must provide at least 4 eligible CPUs, 8 GiB available RAM and 48 GiB free on the Multipass filesystem plus 1 GiB for evidence. The default snap storage or MULTIPASS_STORAGE must correspond to the daemon. Do not run concurrent jobs. No other unreported reservations are assumed. The operator and local clock are trusted.

## Inspect, resume watching and recover

    python3 -IB SubNetN.pyz status "$PWD/job"
    python3 -IB SubNetN.pyz watch "$PWD/job"

Read job/.private/runner.log if the worker exits unexpectedly. A single refused plan creates no VMs. Preserve the refusal report, correct the named prerequisite and use a fresh directory and cohort. If interrupted, confirm the worker has exited before running the following on that same machine with that exact package. Recovery attempts scoped cleanup only. It cannot resume a qualification.

    python3 -IB SubNetN.pyz recover "$PWD/job"

Never purge the host. Preserve job/.private for recovery and never share it. Unknown ownership, stopped inaccessible guests or drift require a residual review by the operator. Prior returns are retained privately during recovery. Report the residual list even if the inventory is otherwise clean.

## Evidence

Return job/SubNetN-Return.tar.gz and the printed SHA-256 privately. A detached checksum is also next to the archive. An exit of zero for a launch means the worker started. A watched run must show FINISHED and PASS. Exit 2 can mean a blocked plan or bad usage. Exit 1 means an error or failed check. A failed job may still produce a useful archive.

Copy the archive to any private directory on Linux and use the same verified executable. Set ARCHIVE to its path and SHA to the independently retained digest.

    python3 -IB SubNetN.pyz review "$ARCHIVE" "$SHA"
    python3 -IB SubNetN.pyz review-slot "$ARCHIVE" "$SHA" 02

The second command reviews only the selected slot after envelope verification. Offline review requires neither VMs nor network access. Digests support comparison against trusted pins. They do not authenticate an untrusted operator. Keep the Engineering assessment separate until Formal has recorded the independent decision.
