# lock

**One network guard, `lock-guard`.** It enforces host policy and decides whether a signed request can run. `allow-network` only requests temporary access. `sandbox` confines programs and their children. Start with [a sandbox self-check](#try-the-sandbox) or [a network preview](#preview-a-network-grant-without-privileges). Both run as an ordinary user and leave the host firewall unchanged.

**IPv4 only.** The lock project and its tools do not support IPv6. The project’s default policy denies both inbound and outbound IPv6 traffic, including loopback. Temporary grants apply only to IPv4.

> [!IMPORTANT]
> **Upgrading an installed guard?** If your version predates IPv6 enforcement, [sign and stage the next revision](guard/README.md#upgrading-the-fixed-engine) before rebooting. Replacing the request client alone leaves the engine digest unchanged.

| Tool | Use it for | Network behavior |
| --- | --- | --- |
| [`sandbox`](#try-the-sandbox) | Limit access to files, processes and system calls for a program and its children. | Offline by default. Select private IPv4 loopback or opt into the host network explicitly. |
| [`lock-guard`](guard/README.md) | Stage a signed host policy and grant one job temporary access to an IPv4 address, port and protocol. | Drops host IPv6 input and output before any exceptions. The supplied policy allows IPv4 loopback and tracked replies. |
| [`allow-network`](#preview-a-network-grant-without-privileges) | Preview a request or submit it to the active guard. | Requests one IPv4 address, port and protocol for a limited time. Cannot activate the guard or edit firewall rules. |

> [!WARNING]
> For live tests, use a disposable VM with console access and a tested snapshot. Follow the [guard guide](guard/README.md) for installation, signed activation and recovery.

See [IPv6 enforcement by tool](NETWORK-GUARD.md#ipv6-policy) for the scope of each control. A grant leaves the program's file access unchanged. You can run `allow-network … -- sandbox --network host …` to combine restrictions. A program can send anything it can read to a permitted destination.

## What if a process gains root?

**[Goal 2](ARCHITECTURE.md#network-threat-model) is the current review standard.** A process that gains host root must still obey the network policy. Gaining root alone must neither expand nor revoke a grant. The guard must reject unauthorized direct attempts to edit or flush its rules or disable enforcement.

**[Goal 1](ARCHITECTURE.md#research-leads-for-goal-1) is under consideration.** I will study whether the guard can also stop a determined root attacker from bypassing the policy indirectly, for example by asking another service to send traffic. Feasibility is still uncertain, and I have not decided whether to adopt Goal 1.

## What the tests establish

In [Test 2](tests/test_2.py), a separate root process with `CAP_NET_ADMIN` changed a control table. The standalone guard's owned table rejected the same six operations. This result depends on protecting the owner socket, boot chain and service manager. Inside a VM the guard controls only the guest. See the [results and limits](guard/VALIDATION.md), [test workflow](.github/workflows/guard-test-2.yml) and [release gates](guard/ACCEPTANCE.md).

Independent [host settings](NETWORK-GUARD.md#planned-host-policy) for LAN, Internet and loopback are still under development.

The [sandbox design principles](ARCHITECTURE.md#sandbox-design-principles) explain why even read access matters. The [roadmap](ROADMAP.md) covers three isolation levels, optional [JSON launch profiles](ROADMAP.md#optional-json-launch-profiles), [opt-in hardware acceleration](ROADMAP.md#hardware-acceleration) and guard installation checks.

## Try the sandbox

Use `sandbox` when a program needs less access than your account has. For example, you can let it read a copy of one document while keeping the rest of your home directory private. Run it as an [ordinary user](ARCHITECTURE.md#sandbox-threat-model).

> [!WARNING]
> Run a program as root only if the task requires it and you fully trust the program and everything it runs. In that case, you won't need `sandbox` in the first place. The launcher refuses to run as root.

The scripts use `/usr/bin/python3 -IS` and the standard library. The sandbox needs 64-bit x86-64 or AArch64 Linux, merged `/usr`, user namespaces, `openat2`, a non-setuid `/usr/bin/bwrap` with the options used here, and `libseccomp.so.2`. On systems with a merged `/usr`, paths such as `/bin` and `/usr/bin` must refer to the same directory with matching mount flags. The launcher imports only the `/usr` side of each pair.

```sh
./sandbox --check
./sandbox --file README.md wc -l /in/README.md
./sandbox --exec-file /usr/bin/echo "hello"
./sandbox --seconds 5 ssh -V
```

| Network mode | What the job can use |
| --- | --- |
| Default or `--network offline` | Private network namespace. Both CLI and GUI deny new IPv4 and IPv6 sockets. |
| `--network loopback` | Private IPv4 loopback shared only with processes inside this job. |
| `--network host` | The host IPv4 network, including local services, subject to host firewall rules. |

Only host mode imports IPv4 DNS servers and the host CA bundle when available. For offline verification or private loopback TLS, pass the required CA file as a [read-only input](#share-selected-files) and select it in the application. Keep certificate verification enabled.

The launcher stops if namespace setup fails. GUI applications can still exchange data and open descriptors with a Wayland peer. Use CLI mode for untrusted documents.

- Options precede the program. The default wall time is 120 seconds. A timeout returns 124. The launcher caps combined output at 16 MiB, escapes terminal controls on a TTY and preserves raw bytes when redirected. Treat redirected output as untrusted.
- Standard input is `/dev/null`. Interactive passwords, PTYs, SSH agent forwarding and the caller's home directory are unavailable. The CLI exposes selected read-only system trees, a private home and temporary storage, five basic devices and private shared memory. It omits procfs and sysfs.
- `--gui` is experimental. It exposes the selected Wayland socket, procfs and more kernel interfaces. It requires Landlock ABI 6 or later for signal and abstract Unix socket scoping. `--bundle` exposes a live read-only vendor directory under `/opt`. Keep the browser's own sandbox enabled. If setup fails, the launcher stops.
- Resource limits preserve tighter inherited values. Some limits apply per process or per real UID. Standalone launches have no aggregate memory guarantee.

### Share selected files

`--file FILE` places a read-only copy at `/in/BASENAME`. Use `--file-as FILE DEST` to choose an absolute path inside the sandbox. The launcher creates missing parent directories only inside the sandbox. The copy stays read-only even in a writable directory such as `/tmp` or `/home/box`.

```sh
./sandbox --file-as "first/report.txt" /work/old/report.txt \
          --file-as "second/report.txt" /work/new/report.txt \
          diff /work/old/report.txt /work/new/report.txt
```

An application may automatically load a file placed at a configuration path such as `/home/box/.config/app/settings`. Choose such a destination only when you intend the application to use those settings.

- The launcher reserves `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/dev`, `/proc`, `/sys`, `/run`, `/var/run`, `/var/tmp` and the selected `--bundle` tree. A file cannot replace an existing sandbox directory, another input or its parent directory.
- Destination components can contain Unicode letters, numbers, combining marks, spaces and `_.-()`. Start each with a letter, number or underscore, optionally preceded by a single dot. Use `--file-as` for hidden files. Empty components, `.`, `..` and trailing spaces are rejected. Each component is limited to 128 characters and 255 bytes.
- Both options share a limit of eight regular files. Paths to source files must contain no symlinks. Each snapshot is limited to 16 MiB. The 32 MiB total includes any `--exec-file` snapshot, which keeps its original simple ASCII basename.
- A copy protects the original from writes. The program can read all the contents, including embedded metadata. A new name inside the sandbox does not hide the source path from the caller's command line or a signed launch request.

## Preview a network grant without privileges

Preview one job as an ordinary user. The client prints the intended request locally without contacting the guard or signer. No administrative privileges are needed.

Both preview and submission reject a request if even the smallest possible signed challenge exceeds 3,000 bytes. Unicode names can take more space when escaped in JSON. Shorten long paths or arguments if needed. The guard checks the final size once it knows the resolved executable path, IDs and timestamp.

```sh
./allow-network --preview --ip 10.0.0.20 --port 8080 --proto tcp --seconds 20 -- /usr/bin/curl http://10.0.0.20:8080/
```

## Network lab procedure

[Install and activate `lock-guard`](guard/README.md) in the test VM. Installation also places the request client in `/usr/local/bin`. As the job user, request the same endpoint from a local terminal.

```sh
allow-network --ip 10.0.0.20 --port 8080 --proto tcp --seconds 20 -- /usr/bin/curl http://10.0.0.20:8080/
```

The client invokes only `/usr/local/sbin/lock-guard run` through `doas` or `sudo`. An administrator invoking the client directly must specify a non-root account with `--user`. The guard verifies its active policy and asks for a [signed job approval](guard/README.md#6-grant-temporary-access-to-one-job). If verification fails, the command stays stopped. The client has no fallback that runs the program itself.

| Option | Request scope |
| --- | --- |
| `--cwd` | Absolute directory accessible to the job account. Defaults to the directory where you requested the job. |
| `--ip` | One numeric unicast IPv4 address. `-l` and `--local` are aliases. |
| `--port` | One required destination port from 1 to 65535. |
| `--proto` | `tcp` by default or `udp`. Also accepts `--protocol`. |
| `--seconds` | 10–7200 seconds, default 600. Also accepts `--ttl`. |

To confine the program as well, install the reviewed `sandbox` executable at `/usr/local/bin/sandbox` and request `-- sandbox --network host curl …`. Put the network option first. Host mode also permits any traffic already allowed by the host firewall. The launcher is the signed executable in this case. Keep secrets out of arguments. See [how a grant works](ARCHITECTURE.md#how-a-grant-works).

### Migrating older installations

**Upgrade the signer, guard, client and sandbox together.** Finish running jobs first. Job approvals now use `lock-job-v2` and bind the working directory, original argument vector and resolved executable path. Obtain a fresh approval after the upgrade. Existing signed host policies keep their format. Back up the matching tools, policy and ledger together and test recovery in a disconnected VM.

Standalone sandbox commands now start offline. Use `--network loopback` for a local test server or `--network host` only if host access is intentional. For the shortcut, use `sandbox --network host allow-network OPTIONS -- PROGRAM`.

The request client replaces the old combined executable. Retire any active installation using its matching version and recovery procedure before replacing it. The installer refuses to overwrite the client while the old runtime marker exists. The new client has no firewall administration or signing commands. Use `lock-guard status` on the host and `lock-guard approve` on the trusted signer.

Replace old configuration-file previews with the request above. Specify a destination and port for every job. The old `--only` flag is redundant and accepted for compatibility. Omitting it never adds Internet access. Wildcard grants and root jobs are unsupported.

## Verification

Run the following checks as an ordinary user **before** activating a guard. The relay experiment needs working IPv4 loopback and Bubblewrap. No external connection, live firewall changes or running systemd manager are required.

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -v
make -C guard test
```

For a machine without Bubblewrap or merged `/usr`, run the input checks with `/usr/bin/python3 -IBS -m unittest discover -s tests -p test_sandbox.py -k SnapshotTests -v`. These checks exercise file copying, input limits and IPv4 resolver selection. Full sandbox verification still requires a supported Linux host. On x86-64, the shadow stack test checks the effective state in the main Python thread and a new thread on both sides of the sandbox. A skip means the host interpreter did not provide an enabled baseline. See [Linux shadow stack status](https://docs.kernel.org/arch/x86/shstk.html).

| Tests | What they exercise |
| --- | --- |
| [Sandbox](tests/test_sandbox.py) | Real CLI launches, filter selection, resource limits, snapshots, terminal output and timeouts. |
| [Request client](tests/test_network.py) | Offline previews, exact arguments, account selection, rejected administrative commands and refusal when the guard is unavailable. |
| [TCP relay experiment](tests/test_1.py) | The default sandbox blocks direct IP socket creation. A local relay exchanges bytes and closes on withdrawal or expiry. The control case uses explicit host mode to reach loopback. |
| [Standalone guard](guard/tests/test_guard.py) | Signed revisions, engine upgrades, approval checks, job launch, installation and Netlink messages. See the [build prerequisites](guard/README.md#requirements). |
| [Test 2 · Guard ownership](tests/test_2.py) | Offline checks reject invalid controls and unexpected lab results. See the [lab guide](guard/README.md#1-test-before-installation) for the explicit ownership, traffic and boot modes. |
| [Goal 2 · Root and grant scope](tests/GOAL2.md) | Offline signed requests and failure handling. The separate traffic lab checks the same process before and after a UID change, on reused and new UDP sockets. |

[Live packet tests](ARCHITECTURE.md#acceptance-tests), signed job execution and boot recovery need a separate lab. Wayland and AArch64 also need verification on suitable systems.

## Engineering references

- [Bubblewrap environment discussion](https://github.com/containers/bubblewrap/issues/725) and [Flatpak's X11 discussion](https://github.com/flatpak/flatpak/issues/938) explain why the launcher supplies a minimal environment and treats abstract Unix sockets separately when sharing the IP network.
- [Linux seccomp precedence](https://docs.kernel.org/userspace-api/seccomp_filter.html), [Bubblewrap's stacked-filter tests](https://github.com/containers/bubblewrap/blob/main/tests/test-seccomp.py) and [Moby's glibc thread regression](https://github.com/moby/moby/issues/42680) inform the per-mode denial check and the filtered `clone` fallback. The marker checks filter selection. Individual rules still need behavioral tests.
- [Signal masks](https://man7.org/linux/man-pages/man2/sigprocmask.2.html) and [resource limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html) describe the inherited state exercised by the timeout and limit tests.
- [Landlock scopes](https://docs.kernel.org/userspace-api/landlock.html) document the GUI IPC restrictions and their limits.
- [systemd's nftables integration discussion](https://github.com/systemd/systemd/issues/22527), [an independent policy manager](https://github.com/mk-fg/systemd-cgroup-nftables-policy-manager) and [cgroup v2 events](https://docs.kernel.org/admin-guide/cgroup-v2.html) inform the service identity and population checks around rule installation.
- [nftables expressions](https://manpages.debian.org/trixie/nftables/nftables.8.en.html), [element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts) and [OpenSSH allowed signers](https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS) describe the policy primitives used by the guard.
