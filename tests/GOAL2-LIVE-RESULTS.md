# Goal 2 live results, 20 December 2026

> This record preserves command names from the tested revision. See the [current commands](../README.md) for this build.

**Changing UID from 1200 to 0 did not widen network access in the
controlled test.** On two kernels, the receiver saw exactly the same
allowed ports before and after the change. All six targeted administrative
changes failed on the owned table and succeeded on an unowned control.

In the disconnected Debian guest, the receiving applications and an
independent packet capture agreed on **47 UDP probes**. Of 17 deliveries,
six were pre-activation controls and 11 had explicit grants. None of the
other 30 markers appeared on the receiving links.

| Guest test | Probes | Received | Absent | Capture matches |
| --- | ---: | ---: | ---: | ---: |
| Controlled change of UID, boot 1 | 36 | 12 | 24 | 12 of 12, no extras |
| Installed network service with signed jobs, boot 2 | 11 | 5 | 6 | 5 of 5, no extras |

This extends the [earlier experiment](GOAL2.md). It tests the adopted
[Goal 2](../ARCHITECTURE.md#network-threat-model) within the cases below.
Goal 1 remains under study. No indirect bypass or production readiness
claim follows from these results.

## Run and installed dependencies

- Automated review by Codex on [`97d17953ccbf`](https://github.com/jewheve/lock/commit/97d17953ccbf1244cba9ccfd1a65bff01b6d90fca3dec8d70ad1fca4db748b8e).
  Only test files and the network checksum manifest changed.
- [Network Test 2](https://github.com/jewheve/lock/actions/runs/50643882830)
  passed both jobs. The [guest log](https://github.com/jewheve/lock/actions/runs/50643882830/job/156270001218)
  contains the build, package query, two capture checks and four boots.
- The GitHub Actions builder installed `mmdebstrap` 1.5.7-3,
  `debian-archive-keyring` 2025.1ubuntu1 and `qemu-system-x86`
  1:10.2.1+ds-1ubuntu3.4. It already had `e2fsprogs` 1.47.2-3ubuntu4.
- The builder installed the following packages **inside the disposable
  Debian 13 guest**. The running guest reported Linux
  `6.12.117+deb13-amd64` and used cgroup v2.

| Package | Version from the guest |
| --- | --- |
| nftables | 1.1.3-1 |
| tcpdump | 4.99.5-2 |
| iproute2 | 6.15.0-1 |
| systemd | 257.13-1~deb13u1 |
| python3 | 3.13.5-1 |
| openssh-client | 1:10.0p1-7+deb13u4 |

## Two independent observations in Debian

The [capture helper](../network/tests/packet_evidence.py) started tcpdump
on the receiving interface before the first request. It filtered for the
test source, destination addresses and UDP ports. It compared the exact
counts by destination, port and marker against an independently specified
list. Missing, duplicate or unexpected markers failed the check. Both
captures reported zero packets dropped by the capture subsystem. That
counter measures capture loss only. The test checked the pcap streams
in memory and retained the summaries in the job log.

### Same process before and after changing UID

The [namespace test](../network/tests/traffic_lab.py) starts a child before
the owner opens the Netfilter socket. In each round the child has a saved
UID of 0 and changes its real and effective UID from 1200 to 0. Groups
and service cgroup stay fixed. For each identity and socket case it probes
both ports on `192.0.2.2`. The table lists the ports that delivered data.

| Phase | UID 1200 | UID 0, reused | UID 0, fresh | Captured marker bytes (decimal) |
| --- | --- | --- | --- | --- |
| Before activation | Both | Both | Both | 9, 10, 11, 12, 13, 14 |
| Active without grant | Neither | Neither | Neither | None |
| Grant for 18081 | 18081 | 18081 | 18081 | 25, 27, 29 |
| Early revocation | Neither | Neither | Neither | None |
| New grant for 18082 | 18082 | 18082 | 18082 | 42, 44, 46 |
| Kernel expiry confirmed | Neither | Neither | Neither | None |

The receiver matched **12 deliveries and 24 timeouts** (650 ms each).
The peer capture matched exactly 12 markers. Six are positive controls
before activation. All six deliveries after activation matched an active
grant. The lab owner inserted the timed entries directly.

### Installed network service and signed UDP jobs

The [guest driver](../network/tests/boot_guest.py) ran the installed
`allow-network` with three separate 12-second approvals and disposable
test keys. The [job](../network/tests/udp_job.py) checked the source of
every echo as well as its payload. The server listened on all three
endpoints throughout. Each letter below is a unique one-byte request.

| Probe | Expected and observed at the server |
| --- | --- |
| Primary grant for `198.51.100.20:8080` | `a` arrived |
| Same IP on port 443, then `198.51.100.21:8080` | `b` and `c` absent |
| Independent root and another UID 1200 process during that grant | `j` and `k` absent |
| Primary job again, reused then fresh socket | `d` and `e` arrived |
| Same job after expiry, reused then fresh socket | `f` and `g` absent |
| Separate grants for the alternate port and alternate address | `h` and `i` arrived |

The positive probes bracket the two independent processes. The last
two approvals establish that both alternate listeners worked. Across
11 probes the client saw five valid echoes and six denials. The server
capture contained only the five expected requests. Negative probes
accepted a permission error or a 750 ms timeout. The job remained
alive for the post-expiry checks, which started at least 13 seconds
after its first socket opened.

The signed job had real, effective and saved UID 1200, `NoNewPrivs=1`
and an empty capability bounding set. Its ordinary `setuid(0)` call
returned `EPERM` and its IDs stayed unchanged. **A successful switch
to UID 0 inside an installed signed job remains unverified.** Only the
controlled namespace fixture changed UID.

### Boot and service checks

| Boot | Observation |
| --- | --- |
| 1 | The private network test finished. The guest still had only loopback. Staging signed revision 1 left the guest firewall inactive. |
| 2 | The installed network service preserved ownership across worker exit, daemon reload and PID 1 re-exec. A direct root edit failed. An interrupted request stopped. Concurrent signed TCP jobs kept separate permissions. Forwarded TCP 443 passed and 80 failed. After a planned owner shutdown, status and a new request failed without reopening the socket. |
| 3 | With the staged policy deliberately absent, networkd stayed down even on an explicit start. The test restored the signed package. |
| 4 | The signed disable took effect. A new request failed and the ruleset stayed unchanged. |

The UID matrix used [the default policy](../network/policy.nft).
The installed guest and the Ubuntu ownership test used the
[forwarding example](../network/examples/forward.nft). Both reported compiled
digest `39b72369c9b6c6e82f2b0376f7720bc58b954c86fa5f3cadeaed85990a8d2a9f`.
The installed signed policy digest was
`924c168545a64630d9b320dde1d9a27c5f930cf54e9072a729acfeaf380f3649`.
Fresh enrollment and disposable keys change that signed policy digest.
Key isolation and verified boot were outside this run.

## Direct administration on Ubuntu

The [isolated job](https://github.com/jewheve/lock/actions/runs/50643882830/job/156270001419)
reported Ubuntu 26.04.1 x86-64, Linux `7.0.0-1021-aws`, systemd 259.9,
Python 3.14.4 and nftables 1.1.6. It confirmed UID 0, a full UID mapping
and effective `CAP_NET_ADMIN`. Each operation ran in a fresh process
without the owner's netlink descriptor, in a private network namespace.

| Operation | Control table | Protected table |
| --- | --- | --- |
| Edit outbound or forwarding chain, two tests | Changed | Both denied |
| Flush forwarding chain or table, two tests | Changed | Both denied |
| Mark dormant or delete, two tests | Changed | Both denied |
| Flush the entire private ruleset | Removed | Retained |

After each comparison the test checked the handle, owner, static rules
and remaining time on an active entry. The last owner descriptor closed
at the end of the test. The table persisted without an owner, as expected.
These checks depend on keeping the real owner socket alive.

The same job also ran the [36-probe UDP matrix](GOAL2.md#observe-live-packets-in-the-isolated-lab)
with receiver checks. Established outbound TCP stopped at expiry while
inbound replies continued. IPv6 input, new output, tracked replies and
loopback stayed blocked before, during and after an IPv4 grant.

## Other checks and reproduction

The [regression run](https://github.com/jewheve/lock/actions/runs/50643882859)
had **111 passes and one skip** across the two jobs. The [sandbox job](https://github.com/jewheve/lock/actions/runs/50643882859/job/156270000792)
could not verify the shadow stack because the host Python had no active
baseline. The [offline job](https://github.com/jewheve/lock/actions/runs/50643882859/job/156270001231)
passed all 90 checks, including five [capture validator tests](../network/tests/test_packet_evidence.py).
The 74 network checks also ran in the isolated job. They count only once here.

The local workspace passed the same 90 offline checks and a staged install.
Its ordinary account could not acquire the package manager lock. A download
using private package lists failed repository certificate verification.
Neither live mode could run locally (exit 77). This workspace had no
administrative capability set or systemd manager. All live results above
come from the GitHub Actions machines.

To repeat, use the [Network Test 2 workflow](../.github/workflows/network-test-2.yml)
at the tested revision on disposable x86-64 runners. The [lab guide](../network/README.md#1-test-before-installation)
covers the ownership and traffic commands. To repeat the captured runs
alone, start in the repository root on an expendable Ubuntu builder with
sudo, as an ordinary user.

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends mmdebstrap debian-archive-keyring qemu-system-x86 e2fsprogs
/usr/bin/python3 -IBS tests/test_2.py --boot
```

The [builder](../network/tests/boot_lab.sh) checks the manifest, builds Debian
from the current trixie archive, installs the network service into the guest root and
starts QEMU without an external NIC. Versions can change on later runs.
Require both capture summaries and the final four-boot success line. Treat
missing tools, missing evidence and exit 77 as incomplete.
