# Lock 0.3 design review

18 December 2026 · Linux process isolation and network approvals · Comparison with 0.2

Lock contains two commands. `sandbox` limits the files and system calls available to a process. `allow-network` asks the owner to approve network access for one job. The tools share the host kernel. The local tests cover command-line isolation and signatures. Live firewall behavior still needs validation.

## Deployment recommendation

Test `sandbox` first in a disposable copy of the guest that runs the SSH client. On a trusted virtualization host, limit that guest's traffic to the worker's service address and port. Use a dedicated, narrowly authorized SSH key and pin the worker's host key. A guest IP address alone cannot identify the process making a connection.

**Keep the example network guard off remote management and virtualization hosts.** It drops inbound SSH sessions, IP loopback and forwarded guest traffic. An external firewall reload that flushes the ruleset can remove the guard. Test management access and guest forwarding separately before considering a host deployment.

## Changes since 0.2

| Observation | Change in 0.3 | Evidence |
| --- | --- | --- |
| An intermediate symlink could redirect a file selection | Resolve the whole path with `openat2`, pin the object, check its metadata around the read and seal the memory copy | The earlier version read a test file through a parent symlink. The current CLI rejected the same path |
| Looking up a file by name twice could select a different file | Pin the selected file before reading its contents | A rename test verified that the descriptor continued to refer to the original object |
| A program stored in the caller's working directory was inaccessible | Add `--exec-file` for a single executable snapshot | Ran a local copy of `printf` without exposing its original directory |
| A Unix datagram socket pair could still be created | Restrict CLI Unix pairs to streams and narrow the permitted IP protocols | Live CLI refusal plus inspection of exported seccomp instructions |
| A pipe could supply the approval text | Require foreground terminal interaction and validate the signed request schema | A pipe was rejected. A pseudo-terminal test signed a request with a fresh Ed25519 key |
| The base fingerprint excluded temporary grants | Track each grant's handles, rules, protocol set and timeout under a lock | Simulated changes to grant contents and insertion of an unknown grant were rejected |
| Deleting a firewall table by name could affect a replacement | Bind removal to a random generation and the kernel table handle | Simulated stale timers and replacement tables did not trigger deletion |
| Client cleanup could be interrupted | Add expiring protocol elements and explicit cleanup for departed service cgroups | Local lifecycle tests passed. Kernel expiration still needs a live test |

## How the two commands interact

1. The owner requests a command. The launcher resolves the executable and prepares a signed challenge bound to the current guard.
2. After approval, systemd creates a transient service. A fixed waiting process verifies its UID and cgroup.
3. The launcher verifies the guard again, submits the grant rules and timed set together, reads back the table and checks the resulting state.
4. Only after those checks does it create the start signal. For combined jobs, `sandbox` then prepares and checks isolation before executing the target.
5. The launcher attempts to revoke the grant and clean up on exit. The service runtime and timed nftables elements have separate clocks. Time spent preparing the job reduces the usable grant period.

The recorded fingerprint can detect later changes to the observed rules. It does not independently establish that the kernel implements the intended packet policy. A firewall manager that removes the entire table can restore a more permissive policy.

## Sources and engineering decisions

| Upstream material | Decision |
| --- | --- |
| [Bubblewrap security model](https://github.com/containers/bubblewrap) | The launcher defines the exposed resources. Check the resulting isolation before each target runs |
| [Flatpak symlink advisory](https://github.com/flatpak/flatpak/security/advisories/GHSA-7hgv-f2j8-xw87) and [Bubblewrap mount discussion](https://github.com/containers/bubblewrap/issues/755) | Snapshot regular inputs and use descriptor-based bindings for the Wayland socket and vendor directory. Live mounts still depend on the installed Bubblewrap version |
| [Path resolution](https://man7.org/linux/man-pages/man2/openat2.2.html) and [file seals](https://man7.org/linux/man-pages/man2/F_GET_SEALS.2const.html) | Reject symlinks throughout the path and seal both the input buffers and exported filter |
| [Bubblewrap issue 368](https://github.com/containers/bubblewrap/issues/368) and [Chromium guidance](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md) | Disable nested user namespaces for the CLI. Keep GUI support explicit and preserve the browser's internal sandbox |
| [Moby issue 42680](https://github.com/moby/moby/issues/42680) and [kernel seccomp documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html) | Return `ENOSYS` for `clone3` so glibc can try the filtered `clone` path. Test actual thread creation |
| [Flatpak issue 938](https://github.com/flatpak/flatpak/issues/938) and [network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) | Sharing the network namespace also shares abstract Unix socket names. Restrict Unix socket creation in CLI mode |
| [Landlock](https://docs.kernel.org/userspace-api/landlock.html) and [connect semantics](https://man7.org/linux/man-pages/man2/connect.2.html) | Require GUI scoping and avoid passing inherited session sockets. Already connected sockets have important exceptions |
| [systemd issue 22527](https://github.com/systemd/systemd/issues/22527) and [cgroup policy manager](https://github.com/mk-fg/systemd-cgroup-nftables-policy-manager) | Wait for a fresh service cgroup before resolving its network rule. A recreated service can have a new identity |
| [systemd resource control](https://manpages.debian.org/trixie/systemd/systemd.resource-control.5.en.html) | Verify nftables state explicitly because systemd may ignore set-management failures |
| [nftables](https://manpages.debian.org/trixie/nftables/nft.8.en.html) and [element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts) | Require both a cgroup match and membership in a timed protocol set on each grant |
| [libnftables JSON schema](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html) | Validate the remaining lifetime separately from the stable fingerprint. Different JSON representations may cause a refusal |
| [systemd-run](https://manpages.debian.org/trixie/systemd/systemd-run.1.en.html) and [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) | Disable argument expansion and request aggregate task and memory limits for combined jobs |
| [OpenSSH signatures](https://man.openbsd.org/ssh-keygen) | Use a dedicated signature namespace and validate the fields on the signing device. Require presence and verification for hardware keys |
| [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html) | Treat administrative control of the host as a trust assumption |

These sources informed the implementation. Upstream authors have not reviewed or endorsed Lock.

## Validation record

The development environment used Debian 13 on x86-64, Python 3.13 and Bubblewrap 0.12.0. The suite ran as an ordinary user under additional host restrictions.

| Area | Result |
| --- | --- |
| Local suite | 50 tests passed, up from 18 in 0.2. Includes real execution and simulations |
| CLI isolation | All 15 internal checks passed within the suite |
| OpenSSH and curl | Local program startup, SSH configuration and public-key derivation from a temporary key passed. No remote connection was attempted |
| Signing | Real temporary Ed25519 key and pseudo-terminal. Modified signed fields were rejected |
| Seccomp | Real CLI execution and offline inspection of generated filters for both modes |
| Network lifecycle | Simulated rule changes, startup ordering, denial, rollback and cleanup |
| Boot unit | Static verification with a temporary local executable path. No live systemd activation |
| Isolated network lab | Created a namespace with loopback only. Exited 77 because the nft executable was unavailable |
| Outstanding | Live packet behavior, timeouts, hardware keys, Wayland, browsers, Fedora and AArch64. The development environment returned `ENOSYS` for Landlock |

## Next steps for live validation

Use a disposable virtual machine with a local console and a recovery snapshot. The archive includes the setup and recovery instructions in `docs/network.md`.

1. Run `./network-lab.py` and the documented `allow-network --probe` check. Resolve any skipped or failed checks before a trial.
2. Establish baseline connectivity to two private listeners and an authorized public endpoint. Observe traffic at the receivers and test DNS separately from TCP and UDP.
3. Check ordinary traffic from a user and from UID 0 with the guard active. Test a public grant, a second process under the same UID and a private grant with `--only`. Confirm that only the approved job reaches the selected destinations.
4. Interrupt the approval client. Check new and established connections after the grant expires, then inspect the table after `--reap`. Test boot order and firewall reloads with the recovery console available.
5. Repeat the checks after distribution, kernel, nftables or Bubblewrap changes. Record live packet observations separately from the simulated lifecycle tests.
