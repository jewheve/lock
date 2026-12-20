# lock

Experimental Linux tools for confining programs and controlling outbound connections. Start with [a sandbox self-check](#try-the-sandbox) or [a network preview](#preview-a-network-grant-without-privileges). Both run as an ordinary user and leave the host firewall unchanged.

**IPv4 only.** The lock project and its tools do not support IPv6. The project’s default policy denies both inbound and outbound IPv6 traffic, including loopback. Temporary grants apply only to IPv4.

> [!IMPORTANT]
> **Upgrading an installed guard?** The fixed engine has changed. [Sign and stage the next revision](guard/README.md#upgrading-the-fixed-engine) before rebooting. Existing installations keep their current live rules until activation.

| Tool | Use it for | Network behavior |
| --- | --- | --- |
| [`sandbox`](#try-the-sandbox) | Limit access to files, processes and system calls for a program and its children. | Denies IPv6 socket creation in CLI and GUI mode. IPv4 uses the host network. |
| [`lock-guard`](guard/README.md) | Stage a signed host policy and grant one job temporary access to an IPv4 address, port and protocol. | Drops host IPv6 input and output before any exceptions. The supplied policy allows IPv4 loopback and tracked replies. |
| [`allow-network`](#preview-a-network-grant-without-privileges) | Preview rules or try the original combined guard and grant client. | The active legacy guard blocks IP loopback, inbound SSH and forwarding. It trusts host administrators. |

> [!WARNING]
> Keep the two network labs separate. Use a disposable VM with console access and a tested snapshot for live changes. Follow the [standalone guard guide](guard/README.md) for `lock-guard` or the [legacy procedure](#network-lab-procedure) for `allow-network`.

See [IPv6 enforcement by tool](NETWORK-GUARD.md#ipv6-policy) for the scope of each control. A grant leaves the program's file access unchanged. You can run `allow-network … sandbox …` in the legacy lab to combine restrictions. A program can send anything it can read to a permitted destination.

## What the tests establish

In [Test 2](tests/test_2.py), a separate root process with `CAP_NET_ADMIN` changed a control table. The standalone guard's owned table rejected the same six operations. This result depends on protecting the owner socket, boot chain and service manager. Inside a VM the guard controls only the guest. See the [results and limits](guard/VALIDATION.md), [test workflow](.github/workflows/guard-test-2.yml) and [release gates](guard/ACCEPTANCE.md).

The [planned host settings](NETWORK-GUARD.md#planned-host-policy) and [offline sandbox default](ARCHITECTURE.md#loopback-policy) are still under development. Protection against a fully privileged host administrator remains a [research goal](ARCHITECTURE.md#research-leads-for-goal-1).

## Try the sandbox

Use `sandbox` when a program needs less access than your account has. For example, you can let it read a copy of one document while keeping the rest of your home directory private. Run it as an [ordinary user](ARCHITECTURE.md#sandbox-threat-model).

> [!WARNING]
> Run a program as root only if the task requires it and you fully trust the program and everything it runs. In that case, you won't need `sandbox` in the first place. The launcher refuses to run as root.

The scripts use `/usr/bin/python3 -IS` and the standard library. The sandbox needs 64-bit x86-64 or AArch64 Linux, merged `/usr`, user namespaces, `openat2`, a non-setuid `/usr/bin/bwrap` with the options used here, and `libseccomp.so.2`.

```sh
./sandbox --check
./sandbox --file README.md wc -l /in/README.md
./sandbox --exec-file /usr/bin/echo "hello"
./sandbox --seconds 5 ssh -V
```

- Options precede the program. The default wall time is 120 seconds. A timeout returns 124. The launcher caps combined output at 16 MiB, escapes terminal controls on a TTY and preserves raw bytes when redirected. Treat redirected output as untrusted.
- Standard input is `/dev/null`. Interactive passwords, PTYs, SSH agent forwarding and the caller's home directory are unavailable. The CLI exposes selected read-only system trees, a private home and temporary storage, five basic devices and private shared memory. It omits procfs and sysfs.
- `--file` copies up to eight regular files into `/in`. Use simple, unique ASCII basenames and paths without symlinks. Each file is limited to 16 MiB. The aggregate limit of 32 MiB includes any `--exec-file`. A copy protects the original from writes. The program can read the entire copy.
- `--gui` is experimental. It exposes the selected Wayland socket, procfs and more kernel interfaces. It requires Landlock ABI 6 or later for signal and abstract Unix socket scoping. `--bundle` exposes a live read-only vendor directory under `/opt`. Keep the browser's own sandbox enabled. If setup fails, the launcher stops.
- Resource limits preserve tighter inherited values. Some limits apply per process or per real UID. Standalone launches have no aggregate memory guarantee.

## Preview a network grant without privileges

Save this example as `host.json`. Previewing rules needs no root access, signer or running systemd service. It prints the rules without changing the firewall. Grant previews use a placeholder service name.

```json
{
  "owner": "alice",
  "interface": "eth0",
  "gateway": "10.0.0.1",
  "local": ["10.0.0.0/24"],
  "dns": "1.1.1.1"
}
```

```sh
./allow-network --preview host.json
./allow-network --preview host.json -l 10.0.0.20 --only --protocol tcp --port 8080 --ttl 20
```

The first command prints the default policy. The second adds a 20-second grant for TCP to `10.0.0.20:8080`. **Keep `--only` for a LAN-only grant.** Omitting it here also permits public IPv4 TCP on any port.

| Option | Effect on a job |
| --- | --- |
| No destination options | Allows public IPv4 TCP and UDP via the configured gateway, excluding the listed local networks and reserved ranges. |
| `-l IP` | Adds one private IPv4 address in a configured LAN. |
| `--only` | Removes public access. Requires `-l`. |
| `--port N` | Restricts the port on the LAN address only. Requires `-l`. |
| `--protocol tcp` or `--protocol udp` | Applies to the whole grant. DNS has no special exemption. Use a numeric address for the LAN-only example. |
| `--ttl N` | Sets the job lifetime in seconds, from 10 to 7200. The default is 600. Service startup uses some of that time. |

## Network lab procedure

This lab applies to the current combined `allow-network` executable. For the standalone candidate follow [its own guide](guard/README.md).

**Use a disposable VM with a local Linux virtual console and a tested snapshot.** By default the guard blocks SSH, DHCP, IP loopback, IPv6 and forwarded IP traffic. It can disconnect existing sessions. Keep it off remote machines and virtualization hosts. The trial timer can fail.

### Prepare before activation

- Set up one static IPv4 uplink. Adapt `host.json` to a non-root owner, the interface name, a private gateway, all local prefixes and a public IPv4 resolver. Run both previews again. Verify that a test HTTP listener you control on a second machine is reachable before you activate the guard. This example uses `10.0.0.20:8080`.
- The VM needs systemd 255 or newer, unified cgroup v2, nftables with socket cgroup matching, and OpenSSH with `ssh-keygen -Y` support. The combined example also needs the [sandbox dependencies](#try-the-sandbox) and `curl`.
- Install `allow-network` as a root-owned executable in `/usr/local/bin`. For the combined example, install `sandbox` there too. Put the configuration in `/etc/allow-network/host.json` and one dedicated OpenSSH public key in `/etc/allow-network/owner.pub`. Use root-owned paths without group or world write permissions. Never make the scripts setuid or give them unrestricted privilege escalation rules.
- Keep the Ed25519 private key on a separate trusted signer with the same revision of `allow-network`. Check both clocks and prepare a way to transfer the request and signature while the VM has no IP access. Hardware keys require support for `touch-required` and `verify-required`. A parser check cannot verify the physical authenticator.

### Run a short trial

The administrative examples use `doas`. The job launcher checks for `/usr/bin/doas` first and falls back to `/usr/bin/sudo` if it is absent.

1. From a local virtual console (`/dev/ttyN`), run `doas /usr/local/bin/allow-network --probe`. It checks signer parsing and submits sample rules to `nft --check`. It sends no test packets.
2. Run `doas /usr/local/bin/allow-network --trial` and read the confirmation prompt. The tool schedules guard removal after 180 seconds. Leave time to sign and finish the job. The default 600-second job cannot fit in a trial. Avoid `--lock` during testing because it has no rollback timer.
3. As the configured owner, request the same scope you previewed. Administrative authentication and signed approval are separate steps.

   ```sh
   /usr/local/bin/allow-network -l 10.0.0.20 --only --protocol tcp --port 8080 --ttl 20 sandbox curl --max-time 5 http://10.0.0.20:8080/
   ```

4. On the signer, run `./allow-network --sign /path/to/approval-key` and paste the challenge. Check the host, identity, arguments, destination, protocol, public access flag and lifetime. Return the signature only if the full request matches your intent. Approval expires after 150 seconds. The trial deadline still applies.
5. Check `doas /usr/local/bin/allow-network --status` while the guard is active. Compare the result with what the [external listener observed](ARCHITECTURE.md#acceptance-tests). A successful status check alone cannot prove that a packet was blocked.

### Recover from the console

After interruption, wait for the service to exit. Use `doas /usr/local/bin/allow-network --reap` to reconcile recorded grants for departed groups. Once all grants and pending transactions are gone, `doas /usr/local/bin/allow-network --unlock` removes the guard after local confirmation. If identity checks fail or rollback leaves the VM in an unknown state, restore the snapshot. Keep the launcher version fixed while the guard is active.

**Approval limits.** A signature covers the request, including the executable hash. In the combined example the hashed file is `sandbox`. The signature does not pin `curl` or every file it opens. The launcher starts the job in the account's home directory. Keep secrets out of arguments and requests. An unboxed command inherits standard streams. Treat `--root` as full administrative execution of a supported package manager. See [how a grant works](ARCHITECTURE.md#how-a-grant-works) for the checks and their limits.

## Verification

Run the following checks as an ordinary user **before** activating a guard. The relay experiment needs working loopback and Bubblewrap with `--add-seccomp-fd`. No external connection, live firewall changes or running systemd manager are required.

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -v
make -C guard test
```

For a machine without Bubblewrap or merged `/usr`, run the input checks with `/usr/bin/python3 -IBS -m unittest discover -s tests -p test_sandbox.py -k SnapshotTests -v`. These checks exercise file copying, input limits and IPv4 resolver selection. Full sandbox verification still requires a supported Linux host.

| Tests | What they exercise |
| --- | --- |
| [Sandbox](tests/test_sandbox.py) | Real CLI launches, filter selection, resource limits, snapshots, terminal output and timeouts. |
| [Network guard](tests/test_network.py) | Real previews and temporary Ed25519 signatures. Simulated firewall and service interactions cover rule checks, cgroup replacement, launch ordering and interrupted transactions. |
| [TCP relay experiment](tests/test_1.py) | A test-only filter blocks direct IP socket creation. A local relay exchanges bytes and closes on withdrawal or expiry. The control case uses the stock sandbox to reach loopback. |
| [Standalone guard](guard/tests/test_guard.py) | Signed revisions, engine upgrades, approval checks, job launch, installation and Netlink messages. See the [build prerequisites](guard/README.md#requirements). |
| [Test 2 · Guard ownership](tests/test_2.py) | Offline checks reject invalid controls and unexpected lab results. See the [lab guide](guard/README.md#1-test-before-installation) for the explicit ownership, traffic and boot modes. |

[Live packet tests](ARCHITECTURE.md#acceptance-tests), service teardown and trial rollback need a separate lab. Hardware tokens, Wayland and AArch64 also need verification on suitable systems.

## Engineering references

- [Bubblewrap environment discussion](https://github.com/containers/bubblewrap/issues/725) and [Flatpak's X11 discussion](https://github.com/flatpak/flatpak/issues/938) explain why the launcher supplies a minimal environment and treats abstract Unix sockets separately when sharing the IP network.
- [Linux seccomp precedence](https://docs.kernel.org/userspace-api/seccomp_filter.html), [Bubblewrap's stacked-filter tests](https://github.com/containers/bubblewrap/blob/main/tests/test-seccomp.py) and [Moby's glibc thread regression](https://github.com/moby/moby/issues/42680) inform the per-mode denial check and the filtered `clone` fallback. The marker checks filter selection. Individual rules still need behavioral tests.
- [Signal masks](https://man7.org/linux/man-pages/man2/sigprocmask.2.html) and [resource limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html) describe the inherited state exercised by the timeout and limit tests.
- [Landlock scopes](https://docs.kernel.org/userspace-api/landlock.html) document the GUI IPC restrictions and their limits.
- [systemd's nftables integration discussion](https://github.com/systemd/systemd/issues/22527), [an independent policy manager](https://github.com/mk-fg/systemd-cgroup-nftables-policy-manager) and [cgroup v2 events](https://docs.kernel.org/admin-guide/cgroup-v2.html) inform the service identity and population checks around rule installation.
- [nftables expressions](https://manpages.debian.org/trixie/nftables/nftables.8.en.html), [element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts) and [OpenSSH allowed signers](https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS) describe the policy primitives used by the guard.
