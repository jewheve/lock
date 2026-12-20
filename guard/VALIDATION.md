# Test 2 validation record

20 December 2026 · [Tested revision](https://github.com/jewheve/lock/commit/1a007c37ba423e94692ba7f65f99dd2abc47be9dc591d68c61b895b6b4b4ab05) · [Run 50617308342](https://github.com/jewheve/lock/actions/runs/50617308342) · [Release gates](ACCEPTANCE.md)

**Direct table protection passed in the tested namespace.** A separate UID 0 process with effective `CAP_NET_ADMIN` and a full UID mapping could modify an unowned control table. The kernel denied the same six changes to the owned table. This result assumes a trusted kernel, trusted startup and exclusive custody of the owner socket. Deployment on sensitive systems remains blocked.

## Direct administration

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

## Packet observations

[The traffic lab](tests/traffic_lab.py) connected two private network namespaces by a veth pair. The peer received TCP replies on a connection established before activation and on a new inbound connection. It received UDP only after a grant, on the approved port, until revocation. It stopped receiving new outbound TCP payload after expiry while both inbound connections still worked. These are application-level observations with finite timeouts. Actual SSH sessions and independent packet captures remain outstanding.

## Installed guard on Debian 13

[Guest log](https://github.com/jewheve/lock/actions/runs/50617308342/job/156186889556) · [VM builder](tests/boot_lab.sh) · [Guest checks](tests/boot_guest.py)

QEMU booted a disposable Debian 13 disk four times using Linux 6.12.117+deb13-amd64, systemd 257.13 and nftables 1.1.3. There was no external NIC. Temporary lab keys lived inside the guest. These checks exercise signatures and boot behavior without establishing key isolation or verified boot.

| Boot | Observation |
| --- | --- |
| 1 | Enrolled temporary keys. Checking and staging signed revision 1 left the live firewall unchanged. |
| 2 | The guard and systemd-networkd started. The worker exited after each request. The same owner survived idle periods, daemon reload and PID 1 re-execution. A separate root process changed a control table and failed to edit the guard. A signed UID 1200 job then reached the TCP peer. The staged disable order left the active policy unchanged. |
| 3 | A deliberately missing staged file caused the expected failed boot-unit messages. Networkd stayed inactive even when explicitly requested. The test restored the signed package. |
| 4 | The signed disable order allowed networkd to start without the guard table. Guard status refused to report an active guard. |

On boot 2 the policy digest was `42412c03e5dfbad0eff492124e14bc50623f8e3df74761f72b06bb84da0c886f`, the compiled digest matched the namespace lab, the handle was 2 and the owner port ID was 2701260631. An [earlier four-boot run](https://github.com/jewheve/lock/actions/runs/50616875640) on revision `ac4959e` used the same compiled policy.

**While the grant was active**, a child of the approved UID 1200 job received a reply from TCP port 8080. The job could not reach port 443. Between two successful deliveries on 8080, both root and a different job with UID 1200 were denied on 8080. Two peer namespaces verified forwarding on 443 and 8080 and denial on 80 before, during and after the grant.

**When the operator stopped the owner socket** at the end of the VM trial, status and a new request both failed and the socket stayed inactive. Refusing requests after losing the socket does not preserve table ownership. Protecting the manager and socket from untrusted administrators remains a deployment requirement.

## Offline regression checks

The final trial passed 49 guard tests and the C header assertions both locally and on the hosted runner. The 42 original tests passed locally as an ordinary user. The new launch test failed on the original undefined `ENV` and passed after the switch to `p.ENV`. It intercepts `execve` and verifies the exact environment and arguments. The rejection cases cover changed executable content and a wrong cgroup. Staged unit verification also passed with systemd 257 and the networkd drop-in.

## Remaining release gates

| [Gate](ACCEPTANCE.md) | Test 2 scope | Remaining evidence |
| --- | --- | --- |
| A and B | Offline regression, staging, isolated native compilation and round trip | Repeat against the exact target build and its negative cases. |
| C | Direct ownership behavior passed on the hosted VM | Retain the log and have a second reviewer reproduce it on the target. |
| D | Worker exit, idle, reload and manager re-exec | Exercise interrupted workers and signals during admission. |
| E | IPv4 TCP and UDP, controlled forwarding and root denial | Test IPv4 SSH and alternate IPv4 loopback and LAN policies. Verify IPv6 denial in both directions with external capture and check `::1` locally. |
| F | Signed admission and separate packet expiry checks | Exercise simultaneous signed admissions, interrupted launch and replay on an installed system. |
| G | Missing package, networkd dependency and signed disable | Verify the boot chain, external signer, offline recovery, anti-rollback state and mandatory controls on privileged processes. |
| H | Hosted Linux VMs and a Debian guest | Validate actual VM and firewall managers on a physical test host. Record separate SELinux and AppArmor results. |

## Reproduce and review

1. Use a fresh disposable VM. Record the revision, verify `guard/SHA256SUMS` and follow the [lab prerequisites](README.md#1-test-before-installation). Review the [workflow](../.github/workflows/guard-test-2.yml) before running privileged tests.
2. Run the two namespace tests in the documented order. Retain the logs with the revision. A skip (77), timeout, missing operation, successful protected write or unchanged control leaves the gate open.
3. For the boot experiment use a separate disposable x86-64 builder with the dependencies in the workflow. From `guard/`, run `/usr/bin/python3 -IBS ../tests/test_2.py --boot` as a normal user with sudo available. This downloads Debian packages and builds a temporary disk and root filesystem. Discard the builder afterwards. Never run the guest script directly on a working system.

The observations were reviewed by Codex. Independent review, a trusted boot chain and proof of service and key isolation remain outstanding. This record makes no claim that a fully privileged administrator cannot control the service manager, keys, loader, cgroups, other network paths or the owner descriptor. Repeat the acceptance tests on each target with its actual SELinux or AppArmor policy. Keep external network enforcement in place when the guest is untrusted.
