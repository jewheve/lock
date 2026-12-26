# jail

**`jail` controls which files and network destinations a Linux program can access.** By default it runs the program and its children in an offline sandbox. You can share a read-only copy of a document or request temporary IPv4 access for one job.

**[Project scope](SECURITY.md#resource-usage-and-availability)** — `jail` focuses on process isolation and access control. Resource management and network traffic rate limiting are outside the project's scope.

> I’ll rename the [jewheve/lock](https://github.com/jewheve/lock) repository to `jail` and move it once I finish development and consider it ready for production.

| Command | What it does |
| --- | --- |
| [`jail PROGRAM`](#try-the-sandbox) | Isolate a program and its children. Works without installing network protection. |
| `jail -w PROGRAM` | Allow a sandboxed program to use Wayland. |
| [`jail -a IP:PORT -- PROGRAM`](#preview-a-network-grant-without-privileges) | Request a signed network grant **without sandboxing the program**. |
| [`jail install`](network/README.md#3-install-the-files-without-activation) | Install network protection from the checkout. Activation is a separate step. |
| [`jail check`](network/README.md#5-test-boot-and-verify-ownership) | Verify the active **network** policy and owner socket only. |
| [`jail uninstall`](network/README.md#8-troubleshooting-recovery-and-removal) | Remove inactive network components. Keep the launcher and policy history. |
| [`jail policy`](network/README.md#4-edit-and-sign-native-nftables-rules) | Manage enrollment, signed revisions and approvals. |

Think of network protection as a guard for the host. `jail install` puts the files in place. Activation is separate. After you disable protection and reboot, `jail uninstall` removes those files and keeps the launcher and policy history.

> [!WARNING]
> **Experimental.** Activating the network service can cut off remote access. The default policy [blocks IPv6](NETWORK.md#ipv6-policy), including `::1`. Test the network service only in a disposable VM with console access and a tested snapshot. [Upgrading an existing installation?](#migrating-older-installations)

## Try the sandbox

From the repository root, run this command as a **non-root user**. It leaves the host firewall unchanged.

```sh
./jail --file README.md head -n 1 /in/README.md
```

This prints `# jail` from a private copy of this file. The launcher checks confinement before every launch and stops if it fails. It shares the host kernel. Use a disposable VM when you need a separate kernel.

Only the first argument selects a network command. To sandbox a program named `install`, `check`, `uninstall` or `policy`, put `--` first, as in `./jail -- install --help`.

If the final launch fails, `jail` names the program and returns 127 for a missing program or interpreter, or 126 for other execution errors. A running program can return the same codes. Check the diagnostic on stderr.

The sandbox needs x86-64 or AArch64 Linux, merged `/usr`, user namespaces, `openat2`, `/usr/bin/python3`, non-setuid Bubblewrap at `/usr/bin/bwrap` and `libseccomp.so.2`.

To let a graphical application use the display, pass `-w` or `--wayland` before the program name, as in `./jail -w chromium --ozone-platform=wayland`. This experimental option supports **Wayland only** and requires Landlock ABI 6 or newer. X11 is unsupported.

When testing in a container, use an init process that [reaps exited children](https://github.com/containers/bubblewrap/issues/587), such as Docker's `--init`. Otherwise, repeated runs can leave defunct processes that count toward the user's process limit.

### Share selected files

Use `--file` to copy a file to `/in/` under its original name. Use `--file-as` for hidden files or to choose an absolute path inside the sandbox.

```sh
./jail --file README.md --file-as SECURITY.md /work/security.md \
  wc -l /in/README.md /work/security.md
```

The program can read the entire copy, including embedded metadata. It cannot edit the original. Choose configuration paths carefully because applications may load those files automatically.

<details>
<summary>File names, reserved paths and storage</summary>

- Share up to eight regular files. Source paths cannot contain symlinks. The launcher copies each file in chunks. Large files, including sparse files, still need space for the full snapshot and a temporary copy during setup.
- Destination names support Unicode letters, numbers, combining marks, spaces and `_.-()`. Start each component with a letter, number or underscore, optionally after one dot. Each component allows 128 characters and 255 bytes at most.
- Empty components, `.`, `..`, trailing spaces and conflicting paths are rejected. The launcher reserves `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/dev`, `/proc`, `/sys`, `/run`, `/var/run`, `/var/tmp` and the selected `--bundle` tree.
- `--exec-file` runs a copy of an executable with a simple ASCII filename. Renaming a copy does not hide its source path from the command line or a signed request.

</details>

### Choose a network mode

Put sandbox options before the program. Use `--network` and `--bundle` at most once each. You can repeat `--file` and `--file-as`. Run `./jail --help` for all options.

| Option | Network access |
| --- | --- |
| `--network offline` (default) | No new IPv4 or IPv6 sockets. |
| `--network loopback` | Private IPv4 loopback shared only within this job. |
| `--network host` | Host IPv4 network, including local services, subject to the host firewall. |

Only host mode imports the host's IPv4 DNS servers and CA bundle when available. Selecting it does not request a firewall exception. For offline or loopback TLS, share the required CA file and keep certificate verification enabled.

<details>
<summary>Runtime behavior and experimental Wayland access</summary>

- The sandbox has no built-in timeout. It inherits the caller's resource limits except for the [core dump limit](SECURITY.md#resource-usage-and-availability). Use host controls for job-wide quotas or a deadline.
- Standard input is `/dev/null`. The sandbox has a private home and temporary storage with system default `tmpfs` sizes.
- The launcher escapes terminal control characters and forwards redirected output as raw bytes without a size cap. Treat it as untrusted. If a pipe stops draining, output can block until the reader resumes, closes the pipe or you interrupt the launcher.
- `--wayland` exposes procfs and a Wayland peer that can pass file descriptors. For untrusted documents, prefer running without display access. Keep browser sandboxing enabled.
- `--bundle` exposes a live, read-only vendor directory under `/opt`.

</details>

## Preview a network grant without privileges

This prints a JSON request for 20 seconds of TCP access. It does **not** run curl, connect to the destination or contact a network service or signer.

```sh
./jail -a 10.0.0.20:8080 --preview --seconds 20 \
  -- /usr/bin/curl http://10.0.0.20:8080/
```

`-a` (also `--allow-only`) requests one signed exception for a numeric IPv4 address and port. The program keeps its ordinary file access. Existing firewall permissions still apply. Without `--preview`, the request requires an active network policy and signed approval. It fails without launching the program if verification fails.

TCP is the default. Use `--proto udp` for UDP. Grants last 10–7,200 seconds and default to 600. Run `./jail -a --help` for all options.

Keep secrets out of arguments. A preview can reject oversized requests early. The network checks the final 3,000-byte limit after adding the job details.

For a sandboxed job, specify the grant duration before `--`. The following preview requests 30 seconds of network access. The network service may stop the job after the grant expires.

```sh
./jail -a 10.0.0.20:8080 --preview --seconds 30 \
  -- jail --network host curl http://10.0.0.20:8080/
```

The client checks launcher option syntax and requires a program before asking for approval. It leaves the program's arguments unchanged. Only the launcher checks file paths, file contents and the runtime environment.

## Network lab procedure

1. In the test VM, follow the [installation and recovery guide](network/README.md). The default policy allows IPv4 loopback and [tracked replies](NETWORK.md#host-connections-and-replies).
2. Verify the active network policy, then [request a signed grant](network/README.md#6-grant-temporary-access-to-one-job) from a local terminal. The client cannot activate the network service. The program starts only after approval and verification.
3. To isolate files too, use the installed launcher at `/usr/local/bin/jail` with `-- jail --network host curl …` after the grant options.

**A [network grant](ARCHITECTURE.md#how-a-grant-works) leaves file access unchanged.** Existing firewall permissions still apply. The program can send anything it can read to an allowed destination.

### Migrating older installations

Remove `--seconds` from sandbox options in existing scripts. Keep it before `--` in `jail -a` requests to set the grant duration. Arguments after the sandboxed program name still go to that program.

Replace `sandbox PROGRAM` with `jail PROGRAM` and `allow-network --ip IP --port PORT` with `jail -a IP:PORT`. Use `jail check` to verify network protection only. The old launcher’s `--check` probe now runs only in the test suite.

**Existing network installations require a migration.** Even if your launcher is already called `jail`, this release uses a different firewall table, engine digest and signature namespaces. [Retire the previous installation offline](network/README.md#migrating-from-the-previous-release) before installing this build. Enroll the host again, sign a new policy and obtain fresh job approvals. Standalone launcher users can skip network enrollment.

## Verification

As an ordinary user, run these checks before activating the network service. The full suite needs Bubblewrap, `ps` from procps, IPv4 loopback and the [network build dependencies](network/README.md#requirements).

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -v
make -C network test
```

Without Bubblewrap, you can still run the file and resolver checks.

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -p test_jail.py -k SnapshotTests
```

### GitHub Actions

[Regression tests](.github/workflows/regression.yml) run on non-documentation pushes and pull requests targeting `main` or `experimental/network`. The offline job checks the manifest, kernel headers, workflows and policy tests. The sandbox jobs run on native x86-64 and Arm64 Linux. Job summaries count discovered, run and skipped tests. The x86-64 job also runs a 122-second sandbox check on pushes to `main` and manual runs.

[Network Test 2](.github/workflows/network-test-2.yml) runs on relevant branch pushes and can be started manually on `main`. The [disconnected guest](network/README.md#1-test-before-installation) starts only after the isolated labs pass. Pull requests never trigger these privileged labs. Review the recorded packet counts and skips before drawing conclusions about coverage.

### What if a process gains root?

In [isolated tests](network/VALIDATION.md), a root process could change a control firewall table. The firewall's table rejected the same six operations. This protection depends on the boot chain, service manager and owner socket. Indirect access through another service may still be possible. The sandbox assumes a trusted host administrator.

See the [threat model](ARCHITECTURE.md#network-threat-model) and [open release checks](network/ACCEPTANCE.md) for the limits of these results.

---

[Security reporting](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Network policy](NETWORK.md) · [Engineering references](network/REFERENCES.md) · [Roadmap](ROADMAP.md)
