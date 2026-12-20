# Goal 2 under a change of user ID

Does a process keep exactly the same network permissions when it gains root?
The [adopted goal](../ARCHITECTURE.md#network-threat-model) covers direct
traffic and unauthorized firewall changes. The guard refuses to start a root
job. A process that changes UID within a job must still obey the same policy.

## Run the worker checks locally

From the repository root, use an ordinary account with Python 3.12+, OpenSSH
and a working pseudo-terminal. The second command includes the first suite.

```sh
/usr/bin/python3 -IBS tests/test_goal2.py -v
make -C guard test
```

The [offline tests](test_goal2.py) use disposable Ed25519 keys, real SSHSIG
signing and verification, the worker's `dispatch` path and actual replay
markers in a temporary directory. They substitute file ownership checks,
boot identity, cgroup observations, Netfilter and rule readback. They never
start a service, change credentials or edit a firewall. Two tests run the
actual signer executable on a private pseudo-terminal. They are skipped
when run as root because the signer requires an ordinary account.

| Question | Required observation |
| --- | --- |
| Does the CLI produce usable approvals? | Verify the signed policy, match its digest and submit the CLI's job signature to the worker. Check the exact UDP tuple and timeout. |
| What must the signer reject? | A root request, a different policy digest and an expired challenge each fail without producing a signature. |
| Can an authorized signer launch UID or GID zero? | Both requests fail before any grant. A valid non-root request still works. |
| Can the policy and grant keys substitute for one another? | Neither role accepts the other key. |
| Can a signed request change after approval? | Each of 16 individual changes fails signature verification. The original still works. |
| What if ownership or rules change? | Reject missing or replaced tables, orphaned or changed ownership, a different socket, changed rules and ownership loss during verification. No request is consumed before admission. |
| Can two jobs share a UID and destination safely? | Check distinct cgroup keys, exact release order, refusal while populated and refusal to reuse either approval after release. |
| What if readback changes after insertion? | Withhold the launch receipt, retain the spent marker, refuse a second insertion and allow cleanup after the job leaves. |

Three additional tests feed synthetic replies to the packet observer. A stale
byte, a closed channel, broader access after the UID change or loss of an
allowed flow must fail the experiment.

## Observe live packets in the isolated lab

Use the [existing Test 2 lab procedure](../guard/README.md#1-test-before-installation)
on a disposable VM with console recovery. The [workflow](../.github/workflows/guard-test-2.yml)
already runs these modes. The ordinary test suite only runs offline checks.

1. Run **ownership** to compare the six direct administrative operations on
   the control table and the owned table. Check the control really changed,
   the protected operations failed for the expected reason and readback stayed stable.
2. Run **traffic** in the dedicated transient service. The [packet lab](../guard/tests/traffic_lab.py)
   creates two private namespaces connected only to each other. A single
   sender forks before the owner socket opens. It starts with lab privileges,
   retains a saved UID of zero, then switches real and effective UID from
   1200 to 0 in each round. This is a controlled identity transition. The
   lab keeps group membership and cgroup identity fixed.
3. Run **boot** for the complementary installed-guard checks with signed
   jobs, an independent root process, sibling jobs and service restarts.

Each cell lists the UDP ports the peer must receive on. Each round makes
six observations, one per port for each of three socket and identity cases.

| Round | UID 1200 | UID 0, same socket | UID 0, new socket |
| --- | --- | --- | --- |
| Control before activation | 18081 and 18082 | 18081 and 18082 | 18081 and 18082 |
| Guard active, no grant | Neither | Neither | Neither |
| Grant 18081 | 18081 | 18081 | 18081 |
| Early revocation | Neither | Neither | Neither |
| New grant for 18082 | 18082 | 18082 | 18082 |
| Kernel expiry confirmed | Neither | Neither | Neither |

The observer checks a unique byte per probe. A missing byte counts as a
denial only when the peer explicitly reports a receive timeout. An unexpected
socket error, a stale byte or a broken control channel fails the run. The
second grant also checks that the previously denied listener still works.
The lab checks ownership and the static rules again after expiry.

The traffic lab inserts timed entries directly through the lab owner. It
measures UDP delivery within one service cgroup. The signed-job path and
direct administrative controls have separate tests. A successful run does
not establish verified boot, resistance to indirect delegation or complete
[release readiness](../guard/ACCEPTANCE.md). Record exit 77 as incomplete.
