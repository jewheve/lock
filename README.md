# lock

**`jail` controls which files and network destinations a Linux program can access.** By default it runs the program and its children in an offline sandbox. You can share a read-only copy of a document or request temporary IPv4 access for one job.

> **Project name**
> I’ll rename this project to `jail` and move it once I finish development and consider it ready for production. Until then, the repository stays at [jewheve/lock](https://github.com/jewheve/lock). The command is already called `jail`.

| Command | What it does |
| --- | --- |
| [`jail PROGRAM`](#try-the-sandbox) | Isolate a program and its children. Works without the network guard. |
| `jail -w PROGRAM` | Allow a sandboxed program to use Wayland. |
| [`jail -a IP:PORT -- PROGRAM`](#preview-a-network-grant-without-privileges) | Request a signed network grant **without sandboxing the program**. |
| [`jail install`](guard/README.md#3-install-the-files-without-activating-the-guard) | Install network protection from the checkout. Activation is a separate step. |
| [`jail check`](guard/README.md#5-test-boot-and-verify-ownership) | Verify the active **network** policy and owner socket only. |
| [`jail uninstall`](guard/README.md#8-troubleshooting-recovery-and-removal) | Remove inactive network components. Keep the launcher and policy history. |
| [`jail policy`](guard/README.md#4-edit-and-sign-native-nftables-rules) | Manage enrollment, signed revisions and approvals. |

> [!WARNING]
> **Experimental.** Activating the guard can cut off remote access. The default policy [blocks IPv6](NETWORK-GUARD.md#ipv6-policy), including `::1`. Test the guard only in a disposable VM with console access and a tested snapshot. [Upgrading an existing installation?](#migrating-older-installations)

## Try the sandbox

From the repository root, run this command as a **non-root user**. It leaves the host firewall unchanged.

```sh
./jail --file README.md head -n 1 /in/README.md
```

This prints `# lock` from a private copy of this file. The launcher checks confinement before every launch and stops if it fails. It shares the host kernel. Use a disposable VM when you need a separate kernel.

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
<summary>File names, reserved paths and size limits</summary>

- Share up to eight regular files. Source paths cannot contain symlinks. Each copy is limited to 16 MiB, with 32 MiB total including any `--exec-file` snapshot.
- Destination names support Unicode letters, numbers, combining marks, spaces and `_.-()`. Start each component with a letter, number or underscore, optionally after one dot. Each component allows 128 characters and 255 bytes at most.
- Empty components, `.`, `..`, trailing spaces and conflicting paths are rejected. The launcher reserves `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/dev`, `/proc`, `/sys`, `/run`, `/var/run`, `/var/tmp` and the selected `--bundle` tree.
- `--exec-file` runs a copy of an executable with a simple ASCII filename. Renaming a copy does not hide its source path from the command line or a signed request.

</details>

### Choose a network mode

Put sandbox options before the program. Use `--network`, `--bundle` and `--seconds` at most once each. You can repeat `--file` and `--file-as`. Run `./jail --help` for all options.

| Option | Network access |
| --- | --- |
| `--network offline` (default) | No new IPv4 or IPv6 sockets. |
| `--network loopback` | Private IPv4 loopback shared only within this job. |
| `--network host` | Host IPv4 network, including local services, subject to the host firewall. |

Only host mode imports the host's IPv4 DNS servers and CA bundle when available. Selecting it does not request a firewall exception. For offline or loopback TLS, share the required CA file and keep certificate verification enabled.

<details>
<summary>Runtime limits and experimental Wayland access</summary>

- The default time limit is 120 seconds. Set it with `--seconds` (1–3,600). Time spent waiting for an output pipe to drain counts toward this limit. Timeouts return 124.
- Combined output is limited to 16 MiB. Treat redirected output as untrusted.
- Standard input is `/dev/null`. The CLI has a private home and temporary storage. Its 1 GiB address-space limit applies to each process. For a limit across the whole job, use a [cgroup v2 memory limit](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files) and verify it on the host.
- `--wayland` exposes procfs and a Wayland peer that can pass file descriptors. For untrusted documents, prefer running without display access. Keep browser sandboxing enabled.
- `--bundle` exposes a live, read-only vendor directory under `/opt`.

</details>

## Preview a network grant without privileges

This prints a JSON request for 20 seconds of TCP access. It does **not** run curl, connect to the destination or contact a guard or signer.

```sh
./jail -a 10.0.0.20:8080 --preview --seconds 20 \
  -- /usr/bin/curl http://10.0.0.20:8080/
```

`-a` (also `--allow-only`) requests one signed exception for a numeric IPv4 address and port. The program keeps its ordinary file access. Existing firewall permissions still apply. Without `--preview`, the request requires an active guard and signed approval. It fails without launching the program if verification fails.

TCP is the default. Use `--proto udp` for UDP. Grants last 10–7,200 seconds and default to 600. Run `./jail -a --help` for all options.

Keep secrets out of arguments. A preview can reject oversized requests early. The guard checks the final 3,000-byte limit after adding the job details.

For a sandboxed job, specify the grant duration before `--` and the sandbox time limit after `jail --network host`. They default to 600 and 120 seconds respectively.

```sh
./jail -a 10.0.0.20:8080 --preview --seconds 30 \
  -- jail --network host --seconds 20 curl http://10.0.0.20:8080/
```

The client checks launcher option syntax and requires a program before asking for approval. It leaves the program's arguments unchanged. Only the launcher checks file paths, file contents and the runtime environment.

## Network lab procedure

1. In the test VM, follow the [installation and recovery guide](guard/README.md). The default policy allows IPv4 loopback and [tracked replies](NETWORK-GUARD.md#host-connections-and-replies).
2. Verify the active guard, then [request a signed grant](guard/README.md#6-grant-temporary-access-to-one-job) from a local terminal. The client cannot activate the guard. The program starts only after approval and verification.
3. To isolate files too, use the installed launcher at `/usr/local/bin/jail` with `-- jail --network host curl …` after the grant options.

**A [network grant](ARCHITECTURE.md#how-a-grant-works) leaves file access unchanged.** Existing firewall permissions still apply. The program can send anything it can read to an allowed destination.

### Migrating older installations

Replace `sandbox PROGRAM` with `jail PROGRAM` and `allow-network --ip IP --port PORT` with `jail -a IP:PORT`. Use `jail check` for the former network guard status operation. The old launcher’s `--check` probe now runs only in the test suite.

Finish active jobs and back up the tools, signed policy and revision ledger together. Follow the previous release’s signed disable and removal procedure before replacing an unmanaged installation. Retire its public commands and unit files, preserving enrollment and history. Install the new build from a trusted checkout and update the trusted signer. Obtain fresh `lock-job-v2` approvals because the launcher's path and digest have changed.

**Upgrading from before IPv6 enforcement?** [Sign and stage the new engine revision](guard/README.md#upgrading-the-fixed-engine) before rebooting.

## Verification

As an ordinary user, run these checks before activating the guard. The full suite needs Bubblewrap, IPv4 loopback and the [guard build dependencies](guard/README.md#requirements).

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -v
make -C guard test
```

Without Bubblewrap, you can still run the file and resolver checks.

```sh
/usr/bin/python3 -IBS -m unittest discover -s tests -p test_sandbox.py -k SnapshotTests
```

### What if a process gains root?

In [isolated tests](guard/VALIDATION.md), a root process could change a control firewall table. The guard's table rejected the same six operations. This protection depends on the boot chain, service manager and owner socket. Indirect access through another service may still be possible. The sandbox assumes a trusted host administrator.

See the [threat model](ARCHITECTURE.md#network-threat-model) and [open release checks](guard/ACCEPTANCE.md) for the limits of these results.

---

[Security reporting](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Network policy](NETWORK-GUARD.md) · [Engineering references](guard/REFERENCES.md) · [Roadmap](ROADMAP.md)
