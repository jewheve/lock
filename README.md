# lock

Two experimental Python commands for Linux. Use them independently or together, inside a virtual machine (VM) or directly on Linux without a VM.

**Both tools complement VM isolation. Neither replaces a VM.** Inside a VM, they restrict workloads within the guest. The guest's network guard applies to that guest alone. On a standalone system, workloads share the local kernel and the guard applies to that system.

See the [proposed system architecture](ARCHITECTURE.md) for the deployment models, boot policy and temporary network grants. The diagrams describe planned changes. The commands below describe the current implementation.

| Command | What it controls | What still needs your attention |
| --- | --- | --- |
| `sandbox` | Runs a program in a fresh filesystem and process environment with a syscall allowlist. Checks confinement before starting the target. | The program shares your kernel and IP network. It can reach services allowed by the host firewall, including loopback. |
| `allow-network` | Grants an approved systemd job temporary IPv4 access under a separately activated, machine-wide nftables policy. | Programs run with the owner's normal file access unless you explicitly add `sandbox`. |
| `allow-network … sandbox …` | Applies both controls. The network grant covers the job and its descendants. | The job can send any readable data to permitted destinations. |

**For live tests of the experimental network guard, use a disposable VM with a local Linux virtual console.** Its default policy drops SSH, DHCP, IP loopback, IPv6 and forwarded traffic. It can disconnect existing sessions. Keep it off remote management and virtualization hosts. A rollback timer can fail.

## Try the sandbox

Run as an ordinary user. The scripts use `/usr/bin/python3 -IS` and the standard library. The sandbox needs 64-bit x86-64 or AArch64 Linux, merged `/usr`, user namespaces, `openat2`, a non-setuid `/usr/bin/bwrap` with the options used here, and `libseccomp.so.2`.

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

Save a local example as `host.json`. Replace all five values with your lab settings before considering activation. Use one static IPv4 uplink, a private gateway, every local prefix and an explicit public IPv4 resolver.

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
./allow-network --preview host.json -l 10.0.0.20 --only --protocol tcp --port 22 --ttl 30
```

The first command prints the baseline. The second also prints a 30-second grant for TCP port 22 on one private address. The preview uses a placeholder service name. It never starts a service, requests a signature or invokes nftables.

| Option | Scope |
| --- | --- |
| No destination options | Public IPv4 TCP and UDP through the configured gateway, subject to the exclusion list |
| `-l IP` | Adds one private LAN address to public access |
| `--only` | Removes public access and requires `-l` |
| `--port N` | Limits the LAN destination port only. Public access stays enabled unless you use `--only` |
| `--protocol tcp` or `--protocol udp` | Restricts the whole grant, including DNS. Prefer numeric destinations when a resolver is unreachable |
| `--ttl N` | Requests 10–7200 seconds, default 600. Startup consumes part of the job lifetime |

## Network lab procedure

1. Take a VM snapshot and verify console recovery. Use systemd 255 or newer with unified cgroup v2, nftables with socket cgroup matching, and OpenSSH with `ssh-keygen -Y` support. Review the scripts and the preview first.
2. Install both commands as root-owned executables in `/usr/local/bin`. Place the reviewed configuration at `/etc/allow-network/host.json` and one dedicated OpenSSH public key at `/etc/allow-network/owner.pub`. Use root-owned paths without group or world write permissions. Never grant setuid or unrestricted sudoers access to either script.
3. Keep the Ed25519 private key on a separate trusted signer. Run the same revision of `allow-network` there. Hardware keys also require OpenSSH support for both `touch-required` and `verify-required`. A parser check cannot verify the physical authenticator.
4. From the VM console, run `sudo /usr/local/bin/allow-network --probe`. This checks signer parsing and submits the base and temporary rules to `nft --check`. It cannot demonstrate packet behavior.
5. Only in the disposable lab, `sudo /usr/local/bin/allow-network --trial` requests console confirmation and schedules removal after 180 seconds. Use a short TTL. `--lock` has no timer. Avoid permanent activation during testing.
6. As the configured owner, request a job. For example, use `allow-network -l 10.0.0.20 --only --protocol tcp --port 8080 --ttl 20 sandbox curl --max-time 5 http://10.0.0.20:8080/` with your own test listener. The client requires administrative authentication and a separate signed approval. Run `allow-network --sign /path/to/approval-key` on the signer, inspect the full request and return the signature only if it matches your intent.
7. Check `sudo /usr/local/bin/allow-network --status`. After an interruption, wait for the service to exit and use `--reap` as root. It can reconcile a recorded pending transaction or a completed deletion. If identity checks fail, inspect the VM from its console. Use `--unlock` as root after grants are gone, or restore the snapshot if recovery fails.

**Trust boundaries.** Signatures cover the argument vector, launcher hash, identity, policy and grant details. For a composed job the executable hash covers the sandbox launcher. It does not pin every file, interpreter or program the launcher will later open. Relative job paths start from the account's home. Never include secrets in command arguments or approval messages. An unboxed job inherits standard streams. `--root` grants full administrative execution to a package manager.

The guard depends on trusted administrators, routing, systemd and the installed nftables table. A firewall manager that flushes the table can remove enforcement. Checks at grant time cannot continuously detect later changes. Do not mix launcher versions while a guard is active.

## Verification

Run the suite as a non-root user on a suitable Linux host. It needs no live firewall, systemd manager or external network.

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -v
```

| Evidence | Scope |
| --- | --- |
| Real execution on Debian 13 x86-64 with Python 3.13 and Bubblewrap 0.12 | CLI isolation, filter selection, resource limits, snapshots, terminal output, timeout handling and temporary Ed25519 signatures |
| Simulated host interfaces | Grant read-back, cgroup replacement, gate ordering, interrupted transactions and recovery |
| Still requires a separate lab | Live nftables acceptance and expiry, service teardown, trial rollback, hardware tokens, Wayland applications and AArch64 |

For packet tests, observe two private listeners on different ports and a separate public endpoint. Compare the approved job with another process under the same UID. Check TCP and UDP independently, then repeat after expiry and client interruption. Verify recovery from the console before relying on a result.

## Engineering references

- [Bubblewrap environment discussion](https://github.com/containers/bubblewrap/issues/725) and [Flatpak's X11 discussion](https://github.com/flatpak/flatpak/issues/938) explain why the launcher supplies a minimal environment and treats abstract Unix sockets separately when sharing the IP network.
- [Linux seccomp precedence](https://docs.kernel.org/userspace-api/seccomp_filter.html), [Bubblewrap's stacked-filter tests](https://github.com/containers/bubblewrap/blob/main/tests/test-seccomp.py) and [Moby's glibc thread regression](https://github.com/moby/moby/issues/42680) inform the per-mode denial check and the filtered `clone` fallback. The marker checks filter selection. Individual rules still need behavioral tests.
- [Signal masks](https://man7.org/linux/man-pages/man2/sigprocmask.2.html) and [resource limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html) describe the inherited state exercised by the timeout and limit tests.
- [Landlock scopes](https://docs.kernel.org/userspace-api/landlock.html) document the GUI IPC restrictions and their limits.
- [systemd's nftables integration discussion](https://github.com/systemd/systemd/issues/22527), [an independent policy manager](https://github.com/mk-fg/systemd-cgroup-nftables-policy-manager) and [cgroup v2 events](https://docs.kernel.org/admin-guide/cgroup-v2.html) inform the service identity and population checks around rule installation.
- [nftables expressions](https://manpages.debian.org/trixie/nftables/nftables.8.en.html), [element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts) and [OpenSSH allowed signers](https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS) describe the policy primitives used by the guard.
