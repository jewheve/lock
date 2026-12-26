# Network protection in jail

Experimental build for review. Start in a disposable VM with an independent console and a tested snapshot. **Keep this build off remote servers and sensitive systems.** [Test 2](VALIDATION.md) covers specific lab configurations. Blocking outbound traffic can disrupt DNS, DHCP, IPv6, updates and administrative access.

[Release gates](ACCEPTANCE.md) · [Test results](VALIDATION.md) · [Owner rules](policy.nft) · [Fixed rules](engine.nft) · [Optional forwarding example](examples/forward.nft) · [Implementation references](REFERENCES.md)

## What the network service does

[`jail`](../jail) is the public command. Its private helper handles privileged network operations. `jail -a` can only request a job. `jail check` asks the helper to verify current network protection. The network service manages one nftables table, `inet jail`, in the system network namespace. The owner writes native nftables rules and signs each revision on a trusted machine. systemd opens a Netfilter socket and holds its file descriptor between short-lived worker processes. The kernel filters packets and expires temporary grants. The worker exits after each request. The socket unit stays active, and the network service’s job launcher waits for the temporary job to finish.

| Scope | Behavior of the supplied policy |
| --- | --- |
| OUTPUT | Drops IPv6 first. IPv4 tracked replies and IPv4 loopback are allowed. Other outbound traffic needs an owner rule or a grant. |
| INPUT | Drops IPv6. The host firewall still decides which IPv4 connections to accept, including SSH. |
| FORWARD | The example has no forwarding chain. The owner decides which forwarding rules to put in the protected table. Job grants leave forwarding unchanged. |
| IPv6 | The [fixed engine](engine.nft) blocks host IPv6 in both directions, including `::1`, neighbor discovery and established replies. Both chains must start with the IPv6 drop during compilation and live verification. |
| Temporary grants | One unprivileged account, one cgroup v2 job, one numeric IPv4 destination, one port and either TCP or UDP for 10 to 7,200 seconds. |
| Virtual machines | A firewall inside a guest covers only the guest's table. Owning a table on the host gives the network service no control over tables managed by libvirt or firewalld. |

### Security boundary

[Test 2](VALIDATION.md) exercised direct changes by a separate UID 0 process with effective `CAP_NET_ADMIN`. Six operations succeeded on a control copy and failed on the owned table. This depends on maintaining ownership of the Netfilter socket. Closing its last reference leaves a persistent table without that protection.

An administrator who can replace the verifier or trusted keys, control PID 1, pass the socket to another process or change cgroup membership can undermine this design. Restrict those powers through independent system policy and review the boot path. This build includes no deployment-ready SELinux or AppArmor policy. It cannot guarantee protection against delegation to another service or routing changes. [Host availability and traffic rate limits](../SECURITY.md#resource-usage-and-availability) are outside its scope.

## Requirements

- Use a 64-bit Linux test system whose architecture matches the UAPI constants in the [compatibility check](tests/check_uapi.c). Test Linux 6.9 or later with `owner`, `persist`, `nf_tables`, `inet`, connection tracking, `nft_socket`, FIB and cgroup v2 support. Check the actual features even on newer kernels.
- Run systemd as PID 1. The target is systemd 257 with Netfilter Netlink socket support and a `systemd-run` that accepts `--expand-environment=no`. Avoid containers that share the host network namespace.
- Install Python 3.12 or later at `/usr/bin/python3` with `os.unshare`, `os.pidfd_open` and glibc. There are no pip dependencies. The network service expects `/usr/sbin/nft` with JSON, both table flags and concatenated key types, and `/usr/bin/ssh-keygen` with SSHSIG support. Tests also require make, a C compiler and recent Linux headers.
- Keep the signer's clock close to the host clock. Use a static IPv4 address for the first trial. Have a way to transfer files and signatures while disconnected.
- Use `jail -a` for temporary requests. Only the network service can authorize and apply a grant. The ordinary `jail PROGRAM` sandbox works independently. A network grant provides no file isolation.

Install dependencies while the machine still has network access. On Debian 13 or an Ubuntu release with compatible packages, start with the following commands.

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends python3 make gcc libc6-dev linux-libc-dev nftables openssh-client iproute2
```

On Fedora, install the equivalent packages.

```sh
sudo dnf install python3 make gcc glibc-devel kernel-headers nftables openssh-clients iproute
```

Check where the distribution installs `nft`. Never create a link to an untrusted binary. Avoid enabling another nftables service to load these files. Review other services that manage their own rules.

## 1. Test before installation

Run the examples from the `network/` directory of a trusted checkout. Compare the checksums with your saved review copy. The manifest detects changes to the files. Anyone who can replace the manifest can also replace its checksums.

```sh
sha256sum -c SHA256SUMS
/usr/bin/python3 --version
systemctl --version
/usr/sbin/nft --version
test -e /sys/fs/cgroup/cgroup.controllers
make test
```

The [Test 2 entry point](../tests/test_2.py) runs offline checks by default. Run `/usr/bin/python3 -IBS ../tests/test_2.py -v` to run them separately. Review the code before running the kernel test. Run it only on an isolated test machine.

```sh
sudo /usr/bin/python3 -IBS ../tests/test_2.py --ownership
```

Test 2 requires UID 0 with the full UID mapping and effective `CAP_NET_ADMIN`. The test creates a network namespace in its own process and checks that it is distinct from the host and empty before invoking `nft`. Only inside that namespace does it exercise a ruleset flush with a control table, ownership transfer, last close, timed element insertion and removal. It configures no interfaces and starts no services. Exit code 77 means the test could not complete. Stop on any nonzero exit. This test does not exercise PID 1 or send packets.

For the packet test, use a trusted local directory on the test machine. The test runs in a randomly named unit under `system.slice` and connects two new namespaces with a veth pair. Neither namespace connects to the host network. The test expects iproute2 at `/usr/sbin/ip`.

```sh
unit="jn$(tr -d '-' < /proc/sys/kernel/random/uuid)"
sudo systemd-run --unit="$unit.service" --slice=system.slice --service-type=exec \
  --wait --pipe --collect /usr/bin/python3 -IBS "$PWD/../tests/test_2.py" --traffic
```

The lab requires working IPv6 in the test namespaces. It proves delivery on the link and `::1` before installing the network service. It then verifies that the host firewall denies inbound UDP, new outbound UDP, tracked UDP replies and loopback over IPv6 before, during and after an IPv4 grant. Static neighbor entries keep these checks independent of neighbor discovery.

For IPv4, replies to both new and existing inbound TCP connections must pass. UDP must fail before a grant, after revocation and on the wrong port. Outbound TCP data must stop when the grant expires. Test real SSH, client approval and worker exit separately. Stop if any check fails.

The disconnected QEMU guest also checks packet captures on its private receiving links. The TCP test expects one byte on the granted connection, no second byte after expiry and a reply on each of two inbound connections after expiry. The installed `jail -a` test also starts a sandbox with a 10-second TCP grant. The peer must receive X during the grant, see no Y from the same connection after expiry and receive Z under a fresh grant. The second job confirms that the peer and capture still work. The builder requires all four capture summaries (12 UDP, 3 TCP, 2 signed TCP and 5 signed UDP markers) with zero reported kernel drops.

The [Test 2 workflow](../.github/workflows/network-test-2.yml) also builds a disconnected Debian guest for the installed network service. It checks cancellation while waiting for approval, overlapping signed jobs for one user on separate ports, concurrent denial, networkd dependencies, owner loss and removal after signed disablement over four boots. It installs Bubblewrap and `jail` inside the guest to test cancellation after approval. A sandboxed child must reach the approved TCP port, fail on a second port and reach the first again. The guest tests `SIGINT`, `SIGTERM` and `SIGHUP` both before approval and during an active grant. Each cancellation must leave the unit stopped, the launch gate removed and the owner unchanged. The active grant must disappear before expiry. See [reproduction instructions](VALIDATION.md#reproduce-and-review).

The worker permits up to 32 starts per 10 seconds to accommodate short jobs. Each job normally requests status, admission and release. A failed owner check refuses the request before dispatch.

## 2. Create two keys on the owner's machine

For a new installation, run these commands as an ordinary user in a trusted checkout on a separate administration machine. Give each key a different passphrase. If you already have trusted keys, skip key generation and substitute their paths in the examples. Keep both private keys on that machine and disable SSH agent forwarding to the host. A signature proves possession of a key. It cannot prove that the operator entered a passphrase for each action.

```sh
umask 077
mkdir -p "$HOME/.ssh"
ssh-keygen -t ed25519 -a 64 -f "$HOME/.ssh/jail-admin"
ssh-keygen -t ed25519 -a 64 -f "$HOME/.ssh/jail-jobs"
ssh-keygen -lf "$HOME/.ssh/jail-admin.pub"
```

Transfer only `jail-admin.pub` through a trusted channel for initial enrollment. The signed policy includes the public grant key and binds it to that revision. Keep a separate recovery copy of the administration key. There is no unrestricted ownership reset command.

## 3. Install the files without activation

Run `../jail install` from this directory in a trusted checkout. It installs `/usr/local/bin/jail`, private network files and three systemd units. It leaves the running firewall and service activation unchanged. The installer refuses conflicting files or a modified installation. [Retire the previous installation](#migrating-from-the-previous-release) before migrating.

Inspect a staged copy as an unprivileged user. Use a private empty directory for staging. A staged removal accesses only that directory and skips live system checks.

```sh
stage_dir="$(mktemp -d)"
../jail install --destdir "$stage_dir"
find "$stage_dir" -type f -print
../jail uninstall --destdir "$stage_dir"
```

Review the files, compare the public key fingerprint with the owner's copy and use the test machine's console for installation and enrollment.

```sh
sudo ../jail install
sudo systemctl daemon-reload
sudo make verify-units
ssh-keygen -lf ./jail-admin.pub
sudo /usr/local/bin/jail policy enroll ./jail-admin.pub
sudo /usr/local/bin/jail policy identity
```

Record the 32-digit hexadecimal `host` value on the owner's machine alongside the key fingerprint and machine identity. Enrollment deliberately rejects a second attempt. Never clone this identity onto another host. Installation and enrollment leave the live firewall unchanged.

If first enrollment stops before publishing the identity, retry `enroll` with the same public key. The pending file preserves the host ID. The network service refuses a different key or conflicting history. If an identity already exists, check `identity` against your records. A missing ledger on an enrolled machine requires offline recovery.

## 4. Edit and sign native nftables rules

Start from [policy.nft](policy.nft). The network service expects a single table whose declaration begins exactly with `table inet jail {` and a regular chain named `outbound`. For example, these rules allow loopback and access to a printer.

```nft
oifname "lo" accept
ip daddr 192.168.50.20 tcp dport 631 accept
```

- To allow an entire LAN, replace the printer rule with a rule such as `ip daddr 192.168.50.0/24 accept`. Substitute the actual network. To block loopback by default, remove the `lo` rule. To allow Internet destinations, write native rules and specify local and reserved address exceptions explicitly.
- The engine drops IPv6 before accepting tracked IPv4 replies or evaluating the owner's rules. A final verdict in `outbound` takes precedence over grants. A catch-all drop there also blocks grants. Let grant-eligible traffic reach the end of the chain. [engine.nft](engine.nft) supplies the default drop.
- To include forwarding, add a `filter` base chain named `forward` inside this table using your own policy. The [example](examples/forward.nft) is for a lab. The network service never migrates rules automatically. Forwarding in other tables remains outside its protection. If rules span several tables or share one with INPUT, review table ownership and test the complete path before claiming protection.
- Use one ASCII file of at most 64 KiB without includes, global commands or escape characters. Omit extra tables, INPUT, other hooks, helper chains, maps and mutable sets. The engine reserves `tcp4`, `udp4`, `jail_input` and `jail_output`. The network service also rejects certain jumps, packet modifications and delegation mechanisms. It accepts a limited subset of native nftables syntax. The owner remains responsible for rule semantics and priority.
- Review the entire policy on the signing machine, including the engine. Never load either file directly into the host firewall with `nft`.

On the owner's machine, enter the host ID recorded through the trusted channel and sign the first revision.

```sh
read -r HOST
../jail policy sign --host "$HOST" --revision 1 \
  --key "$HOME/.ssh/jail-admin" --grants "$HOME/.ssh/jail-jobs.pub" \
  --rules policy.nft --out policy-1.json
```

Save the digest printed by the signer alongside the package. Transfer a copy of `policy-1.json` to the host and use the console.

```sh
sudo /usr/local/bin/jail policy check ./policy-1.json
sudo /usr/local/bin/jail policy stage ./policy-1.json
sudo /usr/local/bin/jail policy identity
```

`jail policy check FILE` verifies the signature and revision and tests compilation and ownership acquisition in an isolated network namespace. The host firewall stays unchanged. `stage` repeats these checks and records the package for the next boot. Compare `digest` with the signer's record. `jail policy check FILE` accepts only the next revision. The separate `jail check` command verifies live network protection. After staging, use `identity` to inspect the recorded revision. It waits up to 30 seconds for the client lock so it can read the policy and revision record together. If that wait times out, repeat `identity` after the current operation finishes.

## 5. Test boot and verify ownership

**Never start the boot unit manually during an ordinary session.** There is a short interval between the exit of `nft` and the persistent socket taking ownership. Keep the external network disconnected and untrusted programs stopped through final verification. systemd ordering alone cannot establish a trusted boot. Disconnect the VM's link from outside the guest for the first trial. If the initramfs or another manager brings up the network early, resolve that path before proceeding.

Identify the service that actually configures networking. This example uses NetworkManager. For systemd-networkd, first confirm the service name and then substitute it in the drop-in path and verification command. Check the role of the service, avoid overwriting any existing drop-in and rehearse recovery from independent media.

```sh
systemctl is-active NetworkManager.service systemd-networkd.service
sudo install -D -m 0644 examples/network-manager.conf \
  /etc/systemd/system/NetworkManager.service.d/60-jail-network.conf
sudo systemctl daemon-reload
sudo systemd-analyze verify jail-network.socket jail-network.service jail-network-boot.service NetworkManager.service
sudo systemctl enable jail-network-boot.service
```

Omit `--now`. Check the dependencies for cycles and reboot the disposable machine from its console. A network policy failure must prevent the selected manager from starting. This dependency leaves independent paths to network access uncovered.

```sh
sudo systemctl status jail-network-boot.service jail-network.socket --no-pager
sudo /usr/local/bin/jail check
sudo /usr/local/bin/jail check
sudo /usr/sbin/nft -n list table inet jail
systemctl show jail-network.service -p ActiveState -p MainPID
```

Both status checks should show `owned` with the same policy digest, owner port ID and table handle. Expect `active (exited)` for the boot unit and `active (listening)` for the socket. After the worker exits, expect `MainPID=0`. A status report describes the instant of inspection. Test actual packet delivery separately. Keep the system out of service until external acceptance tests pass.

## 6. Grant temporary access to one job

Set up an unprivileged account named `alice` and an HTTP listener on the lab network, or adjust the example to match your setup. Approval requires a local terminal. Keep secrets out of command arguments. The `jail-job-v2` signature covers the invocation name, arguments, resolved executable path, digest and working directory. The client sends its current directory unless you select an absolute `--cwd`. Choose a directory the job account can enter. The signature covers path names. It does not freeze the contents of that directory or files subsequently loaded by a program.

Finish old jobs before upgrading. Use the same build on the host and the trusted signer. Request fresh approvals after upgrading.

`jail policy sign`, `jail policy approve` and `jail -a` reject duplicate scope options. The grant request preserves repeated job arguments after `--`.

The resolved executable and its parent directories must be owned by root and protected against group and other writes. The launcher hashes the open file as the job user and executes that descriptor. Native programs retain the requested invocation name. For a shebang script, Linux passes a descriptor path such as `/dev/fd/3` to the interpreter. The read-only script descriptor survives exec. Scripts that locate assets using their own file name may behave differently. The launcher never retries by path.

```sh
sudo /usr/local/bin/jail -a 192.168.50.20:8080 --user alice --cwd /home/alice \
  --proto tcp --seconds 30 -- /usr/bin/curl http://192.168.50.20:8080/
```

The client submits this request to the private network helper. This example grants network access without file isolation. The network service verifies its active policy and creates a transient service that waits for approval. Copy the challenge to the owner's machine. Enter the active policy digest saved from the signer. A staged revision may differ from the running one.

```sh
read -r POLICY
../jail policy approve --host "$HOST" --policy "$POLICY" --key "$HOME/.ssh/jail-jobs"
```

Review the fields, paste the signature alone on one line and press Enter within 150 seconds. Partial input does not extend the deadline. Both `sign` and `approve` display the review and confirmation on the controlling terminal even when stdout is redirected. Standard output contains only the policy digest line or the job signature. The worker consumes the approval before modifying the set. If the outcome is unclear, investigate before making another request. The signing machine opens no general session and keeps its passphrase local.

The worker inserts the cgroup ID, destination address and port into a timed kernel set for TCP or UDP. It computes a conservative launch deadline using the boot clock sampled before insertion and the smaller of the requested duration and the kernel readback. The worker, client and waiting process check this deadline. A scheduling delay between the final check and exec is still possible. The kernel enforces the actual packet deadline. Packets that rely on a grant need a matching set element even on an established connection. The owner's general allow rules continue to apply after a grant expires.

The network service attempts early removal on job exit and may stop a job that runs past the deadline. Expiry follows the kernel clock. Restoring a VM snapshot can affect that clock and the grant state. This client accepts no DNS names, wildcard grants or root jobs.

To cancel a job, press Ctrl+C. The launcher also handles `SIGTERM` and `SIGHUP`. You can cancel while waiting for the client lock before a status or grant request. Each job request, including release, has a 30-second budget to acquire that lock. Once the launcher submits a request, it lets the worker operation finish before handling cancellation.

The launcher closes the launch gate, requests a stop for the job and attempts early release. Cancellation returns 130 for `SIGINT`, 143 for `SIGTERM` or 129 for `SIGHUP`. These codes report interruption. If cleanup is unconfirmed, check the unit and [inspect the grant sets](#8-troubleshooting-recovery-and-removal). A crash or `SIGKILL` can prevent cleanup, so the kernel timeout remains necessary.

## 7. Change the policy or disable network protection

Persistent changes take effect on the next trusted boot. Use the digest from your independent record of the last successfully staged revision. Never rely solely on a value supplied by an untrusted host. Sign only one policy per revision number. To rotate the grant key, include the new public key in the next revision.

```sh
read -r PREVIOUS
../jail policy sign --host "$HOST" --revision 2 --previous "$PREVIOUS" \
  --key "$HOME/.ssh/jail-admin" --grants "$HOME/.ssh/jail-jobs.pub" \
  --rules policy.nft --out policy-2.json
```

To disable the network service, use `--disable` in place of `--rules policy.nft` in the next revision. The signer requires the administration key and the confirmation `DISABLE`. Transfer, check and stage the signed package as before. Staging leaves the running table in place until reboot. On the disabling boot, the boot unit completes and lets the network manager start without creating a firewall table. Expect `jail check` and job grants to fail then. Verify the replacement firewall before disabling the network service.

The socket offers no password-based unlock or general live rule editor. To restore older rules, sign their contents again at a higher revision. Changing a key's passphrase cannot revoke existing copies of that key. If the administration key is lost or needs replacement, regain control of the host, review the history and enroll again in a trusted offline environment.

### Migrating from the previous release

Installations from before the rename need a new host ID and revision history. The new build uses `inet jail`, a new engine digest and the signature namespaces `jail-policy-v1` and `jail-job-v2`. Renaming old files cannot convert their signatures.

1. Disconnect the host externally and use a trusted console. Finish active jobs. Back up the old build, enrollment, signed packages and ledger together. Check the last revision against your independent record.
2. With the **old build and signer**, sign and stage a disable revision for the active network policy. Complete that boot and confirm that the previous firewall table is absent. Follow the [previous release’s removal procedure](https://github.com/jewheve/lock/tree/f99eb2ab33e8a83224dca3b41a09912bcbd85982664d1c0142958901bbbf048f), including its network manager drop-in, boot unit and socket. Keep the host disconnected.
3. Use the previous release's file list to identify and archive its configuration, revision ledger and private library together outside the installation paths. Move aside the verified old launcher at `/usr/local/bin/jail` if it remains. Reboot offline to clear transient state. Never delete a live firewall's state to bypass the installer.
4. Update the trusted signer and install the matching build. Follow sections 3–5 to enroll a new host ID, review the rules using the new table name, sign revision 1 and verify the boot. Record the new host ID alongside the retired one. Keep the old history offline. Reconnect only after `jail check` and the ownership checks succeed. Each new job requires a fresh approval.

### Upgrading the fixed engine

This procedure applies only within the same signature namespace and table name. For an older naming scheme, follow the [migration procedure](#migrating-from-the-previous-release).

Any change to `engine.nft`, including a comment, changes its digest. Plan the upgrade on a disconnected test VM with console access. Keep a backup of the old build, signed policy and revision record together.

1. On the trusted signer, review the new engine and sign the next revision with that build. Use the previous policy digest from your independent record.
2. Install the matching build on the isolated VM. Keep its enrollment and revision record intact. Run `jail policy check` and `jail policy stage` on the new signed package before rebooting.
3. Verify the new revision with `identity`, then repeat the boot and ownership checks in section 5 before reconnecting.

During this transition, `jail policy check` and `jail policy stage` verify the previous signature and revision against the local record. Only that previous revision may reference the old engine. Boot, `identity` and live checks still reject a policy whose engine differs from the installed file. Staging alone never switches the running policy.

## 8. Troubleshooting, recovery and removal

`jail check` verifies ownership and static rules. To check temporary entries and their remaining lifetimes, inspect both sets on the active host. Match the destination, port and job cgroup. Other jobs may have their own entries.

```sh
sudo /usr/sbin/nft -n list set inet jail tcp4
sudo /usr/sbin/nft -n list set inet jail udp4
sudo journalctl -b -u jail-network-boot.service -u jail-network.socket -u jail-network.service --no-pager
sudo /usr/local/bin/jail policy identity
```

| Symptom | Response |
| --- | --- |
| Invalid signature, host ID or engine digest | Compare the files, identity and key with the owner's records. Keep all checks enabled. |
| Compilation failure or missing feature | Check the kernel, nft version, owner rules and system restrictions. Never fall back to an unowned table. |
| Lost ownership, socket mismatch or missing worker receipt | Disconnect the network externally, preserve the logs and recover through a trusted boot. Avoid restarting the socket to regain ownership on a live system. |
| Failure after table creation | A persistent table may remain without an owner. The network service leaves it in place. Keep the network isolated and use the recovery console. |
| Interrupted `stage` | Keep the network isolated. Compare the signed package against independent records. Retry `jail policy check` and `jail policy stage` with the same package if the policy was written but the ledger was interrupted. For an existing revision the network service verifies the saved predecessor against the ledger and checks the successor again. Boot never uses that backup. If verification fails, restore a matching backup in isolation. |

Closing the last reference to the socket releases ownership even if the table remains. Avoid stopping or restarting the socket unit during routine maintenance. Never flush the entire firewall. If boot fails, isolate the network externally and start from trusted recovery media. Save every affected file before attempting repairs. Restore a matching set of rules, revision record, key and program, or restore the clean pre-test snapshot. A snapshot may restore stale revisions. Check the latest independent record before reconnecting.

For normal removal, sign and stage a disable revision, complete that boot and confirm that the table is absent and a replacement firewall works. Remove only the drop-in you installed for the network manager. Disable the boot unit and stop the socket as shown below. Back up the following files. The uninstaller removes only the network files recorded by the installer and preserves enrollment, keys and policy history.

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/jail` | Unified launcher retained on removal |
| `/usr/local/lib/jail/` | Private helper, modules, engine and installation receipt |
| `/etc/systemd/system/jail-network{.socket,.service,-boot.service}` | Three system units |
| `/etc/jail/identity.json` and `/etc/jail/next.json` | Enrollment identity and next-boot package |
| `/etc/jail/enrolling.json` | Pending identity during first enrollment only. Published as `identity.json` after the initial ledger is durable. |
| `/etc/jail/previous.json` | Last signed predecessor retained for interrupted staging only |
| `/var/lib/jail/head.json` | Revision number and digests of the message and compiled policy |
| `/run/jail/` and `/run/jail-ready/` | Boot state, worker receipts, consumed approvals and job launch gates |

Run these maintenance commands only after confirming the disabled state and removing the correct drop-in. Reload systemd again after removing the unit files.

```sh
sudo systemctl daemon-reload
sudo systemctl disable jail-network-boot.service
sudo systemctl stop jail-network.socket jail-network-boot.service
sudo /usr/local/bin/jail uninstall
sudo systemctl daemon-reload
```

Removal refuses active units, a remaining firewall table, a pending apply revision, or changed managed files. It never stops services or edits live rules itself. To reinstall after removal, run `sudo ../jail install` from the network directory of the reviewed checkout.

An unrestricted root account can replace root-owned files. The local revision record detects replacement of the policy file alone. Detecting replacement of both files or rollback of the entire disk requires a separate rollback-resistant reference. This build has no integrated verified boot, hardware counter, continuous monitor or automatic network shutdown on loss of ownership.
