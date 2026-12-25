# Test 2 validation record

## Independent capture of TCP data at expiry

21 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/e18224c8d72c69e37a2d3eadfad6d48bb3896e8b583008694432d0e395e38072) · [Guest log](https://github.com/jewheve/lock/actions/runs/50761440958/job/156641568136) · [Isolated labs](https://github.com/jewheve/lock/actions/runs/50761440958/job/156641567616) · [Regression tests](https://github.com/jewheve/lock/actions/runs/50761441078)

The disconnected Debian 13 guest completed four boots on Linux `6.12.117+deb13-amd64` with systemd 257.13, nftables 1.1.3 and tcpdump 4.99.5. In the boot 1 namespace lab, the receiving application and a separate capture on the peer link agreed.

| TCP data on the peer link | Observation |
| --- | --- |
| Outbound connection to port 18080 during the grant | One `X` byte arrived. |
| Same connection after expiry | No `Y` byte arrived during observation. |
| Two inbound connections, one opened before activation and one after | Each received an `X` reply after expiry, confirming that observation continued. |

The capture matched three TCP data markers. The two UDP checks matched 12 and 5 markers. All three reported zero kernel capture drops. A local QEMU TCG run with a separately built Debian 13 guest on Linux `6.12.122+deb13-amd64` reproduced these counts and all four boot outcomes. The signed policy digests were `f948a9844a860f0915d57d63a40995231887b6d675efcc8b12e8905c02457b35` on GitHub and `9425137084d3d53d329b619e89e4a3b6f5cbf87c83bd057fce80a9d50b2ecf88` locally.

Codex reviewed both runs. The regression workflow recorded 150 passes and one skip for an inactive Python shadow stack. The TCP capture covers the synthetic namespace test. Real SSH sessions and capture of the installed signed TCP job remain open.

## Launcher cancellation before and after approval

20 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/123b6a2989636b644e5669772c5fb715d664965c5fbac387ed9073f6bf9dc7d5) · [Guest log](https://github.com/jewheve/lock/actions/runs/50660581129/job/156322219265) · [Isolated labs](https://github.com/jewheve/lock/actions/runs/50660581129/job/156322219075) · [Regression tests](https://github.com/jewheve/lock/actions/runs/50660581161)

The disconnected Debian 13 guest completed four boots on Linux `6.12.117+deb13-amd64`, systemd 257.13, nftables 1.1.3 and Bubblewrap 0.12.0. On boot 2 the lab sent each signal directly to the installed launcher, once while waiting for approval and once during a signed sandbox job.

| Signal | Exit code in both trials | Waiting for approval | Active TCP grant |
| --- | --- | --- | --- |
| `SIGINT` | 130 | Unit stopped | Removed before expiry |
| `SIGTERM` | 143 | Unit stopped | Removed before expiry |
| `SIGHUP` | 129 | Unit stopped | Removed before expiry |

All six trials left the unit inactive, the cgroup empty or absent, the launch gate absent and network status unchanged. Each active trial observed one TCP grant before cancellation and zero afterwards within the 90-second lifetime. The signed policy digest was `649faf8d3ab2195999b3eff895723f5cc845544150cb43be9f6e016680669038`.

Codex reviewed the logs. Regression tests recorded 128 passes and one skip for an inactive Python shadow stack. The guest used direct signals and TCP set readback. Actual terminal loss, worker interruption during admission and independent TCP capture remain unverified.

## Cancelling a signed sandbox job

20 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/c39c437a8952f2d5533ed9000ce2b1f74a7aa218d4d71af46e30628522935b2f) · [Guest log](https://github.com/jewheve/lock/actions/runs/50647323572/job/156280780819) · [Isolated labs](https://github.com/jewheve/lock/actions/runs/50647323572/job/156280780319) · [Regression tests](https://github.com/jewheve/lock/actions/runs/50647323583)

The disconnected Debian 13 guest completed four boots on Linux `6.12.117+deb13-amd64` with systemd 257.13, nftables 1.1.3, Bubblewrap 0.12.0 and libseccomp 2.6.0. On boot 2 the installed client requested a signed `sandbox --network host` job. Inside the private home, the test confirmed that procfs and `/usr/local` were absent. Child processes reached TCP 8080, failed on 443 and reached 8080 again.

The guest observed one TCP grant before interrupting the launcher and zero afterwards, within the 90-second lifetime. The unit stopped, its cgroup was empty or removed, the launch gate disappeared and network status was unchanged. TCP evidence came from the application and set readback. The two separate UDP captures matched 12 and 5 markers with zero capture drops. The signed policy digest was `51e15acb4fcc1e2f6c81a14807735d85d2b409a1083c3fa52ffd3297782da697`.

Regression tests recorded 116 passes and one skip for an inactive host Python shadow stack. Interrupted enrollment, stop errors and interrupted first staging were simulated offline. Codex reviewed the job logs. Independent deployment review remains open.

## Signed job v2 and sandbox retest

20 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/c78464af8fa97c5bf74a3ba0f582b3b1b74cb80d3201dde80eb784488f23821d) · [Regression tests](https://github.com/jewheve/lock/actions/runs/50633352753) · [Isolated labs](https://github.com/jewheve/lock/actions/runs/50633352740/job/156236967953) · [Guest boots](https://github.com/jewheve/lock/actions/runs/50633352740/job/156236968279)

The regression workflow passed 95 tests. The one skipped test required a host Python interpreter with an active x86 shadow stack. Its behavior inside the sandbox remains unverified. The CLI tests covered offline mode, private IPv4 loopback and explicit host access. Offline network tests included a delayed launch, a changed executable and an interrupted policy update. The offline tests simulate these failure conditions.

| Environment | Observations |
| --- | --- |
| Ubuntu 26.04 x86-64, Linux 7.0.0-1024-azure, nftables 1.1.6, Python 3.14.4 | All six control edits succeeded and all six protected edits failed. Outbound TCP data stopped at expiry. UDP revocation took effect. IPv6 input, output, tracked replies and local `::1` were blocked before, during and after the IPv4 grant. |
| Disconnected Debian 13 guest, Linux 6.12.117+deb13-amd64, systemd 257.13, nftables 1.1.3 | All four boots passed. Interrupting approval stopped the waiting unit and preserved ownership. Two overlapping signed jobs for UID 1200 used distinct cgroups and ports. Ending the second job left the first grant usable. Missing policy blocked networkd. A signed disable allowed startup without network protection. |

The guest reported policy digest `c2fa463461dc4cf089838168adc242ddb0440ed0dbaf6212c90d7bb699d1476a`. Both labs reported compiled digest `39b72369c9b6c6e82f2b0376f7720bc58b954c86fa5f3cadeaed85990a8d2a9f`. These are application-level observations in disposable VMs. The [remaining gates](#remaining-release-gates) still apply.

## Earlier baseline

20 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/1a007c37ba423e94692ba7f65f99dd2abc47be9dc591d68c61b895b6b4b4ab05) · [Run 50617308342](https://github.com/jewheve/lock/actions/runs/50617308342) · [Release gates](ACCEPTANCE.md)

**Direct table protection passed in the tested namespace.** A separate UID 0 process with effective `CAP_NET_ADMIN` and a full UID mapping could modify an unowned control table. The kernel denied the same six changes to the owned table. This result assumes a trusted kernel, trusted startup and exclusive custody of the owner socket. Deployment on sensitive systems remains blocked.

### Direct administration

[Isolated lab log](https://github.com/jewheve/lock/actions/runs/50617308342/job/156186889848) · [Test 2](../tests/test_2.py) · [Ownership lab](tests/netns_lab.py) · [Forwarding policy](examples/forward.nft)

The GitHub-hosted Ubuntu 26.04 VM used Linux 7.0.0-1021-aws x86_64, nftables 1.1.6, systemd 259 and Python 3.14.4. The script created an empty network namespace with only loopback. Each command ran in a new nft process without the owner descriptor. The test checked the owner, table handle, static rules and remaining lease after each denial. A syntax error or an unchanged control fails the test.

| Operation | Unowned copy | Owned table |
| --- | --- | --- |
| Add an outbound rule | Changed | Denied |
| Add a forwarding rule | Changed | Denied |
| Flush the forwarding chain | Changed | Denied |
| Flush the table | Changed | Denied |
| Set the dormant flag | Changed | Denied |
| Delete the table | Changed | Denied |
| Flush the private namespace ruleset | Control removed | Table and lease retained |

- Compiled policy SHA-256 was `fa09ee6aa0739ab396acafe3128f57261742f0bfa9d97252fec0f9030f12cd5b`. The run reported table handle 2 and owner port ID 2525. These two numbers vary by run.
- The owner could still add, revoke and expire timed entries. The ownership test uses a synthetic cgroup ID. Closing the last descriptor removed ownership while retaining the table. This is the end of the tested protection.
- [An earlier run of the same ownership test](https://github.com/jewheve/lock/actions/runs/50616621942/job/156184754430) on revision `9c74085` recorded the same compiled digest and verdicts with owner port ID 2281.

### Packet observations

[The traffic lab](tests/traffic_lab.py) connected two private network namespaces by a veth pair. The peer received TCP replies on a connection established before activation and on a new inbound connection. It received UDP only after a grant, on the approved port, until revocation. It stopped receiving new outbound TCP payload after expiry while both inbound connections still worked. These are application-level observations with finite timeouts. Actual SSH sessions and independent packet captures remain outstanding.

### Installed network service on Debian 13

[Guest log](https://github.com/jewheve/lock/actions/runs/50617308342/job/156186889556) · [VM builder](tests/boot_lab.sh) · [Guest checks](tests/boot_guest.py)

QEMU booted a disposable Debian 13 disk four times using Linux 6.12.117+deb13-amd64, systemd 257.13 and nftables 1.1.3. There was no external NIC. Temporary lab keys lived inside the guest. These checks exercise signatures and boot behavior without establishing key isolation or verified boot.

| Boot | Observation |
| --- | --- |
| 1 | Enrolled temporary keys. Checking and staging signed revision 1 left the live firewall unchanged. |
| 2 | The network service and systemd-networkd started. The worker exited after each request. The same owner survived idle periods, daemon reload and PID 1 re-execution. A separate root process changed a control table and failed to edit the network service. A signed UID 1200 job then reached the TCP peer. The staged disable order left the active policy unchanged. |
| 3 | A deliberately missing staged file caused the expected failed boot-unit messages. Networkd stayed inactive even when explicitly requested. The test restored the signed package. |
| 4 | The signed disable order allowed networkd to start without the firewall table. The status check reported no active network policy. |

On boot 2 the policy digest was `42412c03e5dfbad0eff492124e14bc50623f8e3df74761f72b06bb84da0c886f`, the compiled digest matched the namespace lab, the handle was 2 and the owner port ID was 2701260631. An [earlier four-boot run](https://github.com/jewheve/lock/actions/runs/50616875640) on revision `ac4959e` used the same compiled policy.

**While the grant was active**, a child of the approved UID 1200 job received a reply from TCP port 8080. The job could not reach port 443. Between two successful deliveries on 8080, both root and a different job with UID 1200 were denied on 8080. Two peer namespaces verified forwarding on 443 and 8080 and denial on 80 before, during and after the grant.

**When the operator stopped the owner socket** at the end of the VM trial, status and a new request both failed and the socket stayed inactive. Refusing requests after losing the socket does not preserve table ownership. Protecting the manager and socket from untrusted administrators remains a deployment requirement.

### Offline regression checks

The final trial passed 49 network tests and the C header assertions both locally and on the hosted runner. The 42 original tests passed locally as an ordinary user. The new launch test failed on the original undefined `ENV` and passed after the switch to `p.ENV`. It intercepts `execve` and verifies the exact environment and arguments. The rejection cases cover changed executable content and a wrong cgroup. Staged unit verification also passed with systemd 257 and the networkd drop-in.

## Remaining release gates

| [Gate](ACCEPTANCE.md) | Test 2 scope | Remaining evidence |
| --- | --- | --- |
| A and B | Offline regression, staging, isolated native compilation and round trip | Repeat against the exact target build and its negative cases. |
| C | Direct ownership behavior passed on the hosted VM | Retain the log and have a second reviewer reproduce it on the target. |
| D | Worker exit, idle, reload, manager re-exec and launcher cancellation | Exercise interruption of the worker itself during admission. |
| E | IPv4 TCP and UDP, receiving-side UDP and TCP expiry captures, controlled forwarding, root denial and IPv6 denial including `::1` | Test IPv4 SSH and alternate IPv4 loopback and LAN policies. Capture the installed signed TCP job independently. |
| F | Overlapping grants for one UID, interruption before approval, sandbox cancellation after approval and packet expiry checks | Exercise simultaneous submission and replay on an installed system. |
| G | Missing package, networkd dependency and signed disable | Verify the boot chain, external signer, offline recovery, anti-rollback state and mandatory controls on privileged processes. |
| H | Hosted Linux VMs and a Debian guest | Validate actual VM and firewall managers on a physical test host. Record separate SELinux and AppArmor results. |

## Reproduce and review

1. Use a fresh disposable VM. Record the revision, verify `network/SHA256SUMS` and follow the [lab prerequisites](README.md#1-test-before-installation). Review the [workflow](../.github/workflows/network-test-2.yml) before running privileged tests.
2. Run the two namespace tests in the documented order. Retain the logs with the revision. A skip (77), timeout, missing operation, successful protected write or unchanged control leaves the gate open.
3. For the boot experiment use a separate disposable x86-64 builder with the dependencies in the workflow. From `network/`, run `/usr/bin/python3 -IBS ../tests/test_2.py --boot` as a normal user with sudo available. This downloads Debian packages and builds a temporary disk and root filesystem. Discard the builder afterwards. Never run the guest script directly on a working system.

The observations were reviewed by Codex. Independent review, a trusted boot chain and proof of service and key isolation remain outstanding. This record makes no claim that a fully privileged administrator cannot control the service manager, keys, loader, cgroups, other network paths or the owner descriptor. Repeat the acceptance tests on each target with its actual SELinux or AppArmor policy. Keep external network enforcement in place when the guest is untrusted.
