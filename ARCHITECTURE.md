# How lock controls a job

The project targets IPv4 only. The [IPv6 policy](NETWORK-GUARD.md#ipv6-policy) denies inbound and outbound IPv6 by default. All network permissions below apply only to IPv4.

## Independent tools

**Decision.** Separate host policy enforcement from temporary grant requests. The [network guard](NETWORK-GUARD.md) and `sandbox` must each work independently. A live `allow-network` grant depends on the guard. The [legacy combined tool](allow-network) still shares both roles. The [standalone candidate](guard/README.md) includes a separate short-lived worker and a dedicated client command. See [validation limits](guard/VALIDATION.md).

- [`sandbox`](sandbox) confines one program and its children. Under the adopted design, each job starts without Internet or LAN access. The user can opt into either or both for that job without changing the host firewall.
- The network guard enforces the [host defaults](NETWORK-GUARD.md#planned-host-policy) for Internet, LAN and host loopback, including for jobs outside the sandbox. The guard owns firewall changes and validates exceptions. It can enforce its policy without a grant client.
- [`allow-network`](allow-network) requests a signed, time-limited exception for one job. The client must refuse to launch that job if the guard is inactive or cannot verify its policy. Preview and signing do not require a running guard.

**When combined, both policies must permit a connection.** Under the default host policy, a LAN-only sandbox with an Internet-only grant gets neither. If the sandbox detects that a required grant is missing, it should direct the user to `allow-network`. Detection is only a hint. It must never authorize traffic, widen a request or silently invoke the other tool.

## Loopback policy

**Decision adopted, implementation pending.** Outside `sandbox`, the guard will allow IPv4 host loopback (`lo`) by default for ordinary users and root alike. Inside `sandbox`, the default job will have no IP access, even to its own private loopback.

| Sandbox policy | Private loopback | Host loopback | Internet and LAN |
| --- | --- | --- | --- |
| Default, no network | Blocked | Blocked | Blocked |
| Private loopback only | Allowed within the job | Blocked | Blocked |
| Internet, LAN or both | Allowed within the job | Blocked | Only the requested scope, subject to host policy |

Host loopback always requires a separate, explicit exception for that job. The exception alone grants no Internet or LAN access. Outside the sandbox, an untrusted program may still reach a local service that forwards requests. Such services should check which clients may use them.

### Enforcing the offline default

Keep a private network namespace for each offline job. Let [Bubblewrap configure its private `lo`](https://github.com/containers/bubblewrap/blob/v0.12.0/network.c#L137) as usual. In `sandbox`, use seccomp to deny creation of `AF_INET` and `AF_INET6` sockets by the program and its children. This reduces the kernel networking code available to a job that needs no IP connectivity.

Keep the local Unix socket pairs needed for IPC. Prevent the job from inheriting or receiving open IP sockets, since a socket creation filter cannot revoke an existing descriptor. If the launcher cannot enforce the requested isolation, it must stop before starting the program.

**Current behavior differs.** The legacy guard drops IP loopback traffic. The standalone guard blocks IPv6 in both directions and its sample policy allows IPv4 loopback. The sandbox blocks IPv6 socket creation. It shares the host network namespace and can reach IPv4 listeners when the host firewall permits it.

## Sandbox threat model

Assume an attacker controls a program running as an ordinary user and any children it starts. The goal is to protect the rest of the user's files and session from those processes and reduce their opportunities to gain privileges.

For example, a compromised document reader should be able to read the copy supplied through `--file` without being able to modify the original or browse the user's home directory. The reader can still send the copy to any destination the network policy permits.

The launcher rejects root. Before starting the program, it checks that the user and group IDs match the caller's nonzero IDs, that the process has dropped its capabilities and that [`no_new_privs`](https://docs.kernel.org/userspace-api/no_new_privs.html) and the selected seccomp filter are active. If a check fails, the program never starts.

**Root workloads are outside this model.** The sandbox relies on a trusted kernel and host administrator. It offers no containment guarantee after an attacker gains host root. The separate `allow-network --root` option runs a trusted package manager outside the sandbox.

## Network threat model

Assume an attacker can run code as host root (UID 0 in the initial user namespace). The owner controls a separate signing key.

**Goal 1 — Prevent deliberate bypass by host root (future research).** Even an attacker who knows the design must be unable to send traffic outside the host policy and its approved exceptions, directly or through another process. A local design assumes a trusted kernel and must protect its enforcement and boot paths.

**Goal 2 — Block unapproved traffic and direct firewall changes (adopted).** The [guard's policy](NETWORK-GUARD.md#threat-model) applies equally to root. Under the default policy, Internet and LAN access require a temporary grant through `allow-network`. An unauthorized attempt to edit the rules, flush the firewall or turn off the guard must fail. A determined root attacker may still find an indirect way around the policy.

We chose Goal 2 because we expect it to address a large share of likely attacks at a lower cost to build and maintain than Goal 1. This is a judgment about the scenarios below. We haven't measured attack coverage.

| Scenario | Expected under Goal 2 with the default policy |
| --- | --- |
| A compromised program tries to call home, then gains root and retries. | Block both attempts unless the job has a grant. |
| Malware arrives with instructions to turn off the firewall before connecting. | Reject the change and keep blocking traffic. The malware needs no live operator to try this. |
| A job gains root while it already has a permitted connection. | Keep the same destination, protocol and lifetime limits. A change of UID alone does not revoke the grant. |
| An attacker persuades a service to send traffic outside the job's grant. | This indirect path may still work under Goal 2. Goal 1 must prevent it. |

Both goals limit where and when a job can communicate. A compromised job can still send malicious data over a permitted connection.

If the kernel or the entire guest is untrusted, enforce restrictions independently on every network exit. A shared guest IP alone cannot identify individual jobs.

## Current boundaries

**Goal 2 is partly implemented.** The active guard denies IP traffic by default, but host administrators can still remove its rules. It also relies on the local kernel, systemd and routing.

| Control | What the current code enforces |
| --- | --- |
| Scope | `preflight()` requires the [network namespace](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) of PID 1. The guard affects other jobs in that namespace too. Inside a VM it applies to the guest. |
| Default policy | `baseline()` generates nftables rules that drop input, output and forwarded traffic by default. The input chain accepts established IPv4 TCP and UDP replies on the configured interface. |
| Outbound traffic | `permit()` matches the [socket's cgroup](https://github.com/gregkh/linux/blob/v7.3.9/net/netfilter/nft_socket.c#L41-L55), transport and destination scope. Even established outgoing traffic must match a live grant. There is no UID 0 exemption. |
| Administration | `approve()` verifies job requests. `--unlock` follows a separate path with a local root prompt and no owner signature. A firewall manager can remove the table independently of either path. |

### How a grant works

Consider the [LAN-only example](README.md#preview-a-network-grant-without-privileges) for TCP to `10.0.0.20:8080`. A grant belongs to the job's sockets, so another job under the same UID gets no grant of its own.

1. **Approve.** The owner signs the command, execution identity, executable hash, network scope, lifetime and guard generation. With `allow-network … sandbox …` the hashed executable is the sandbox launcher.
2. **Install.** A runner waits inside a transient systemd service. The launcher records a pending grant, installs timed rules and reads them back. It releases the runner only after checking the [same cgroup](https://github.com/systemd/systemd/issues/22527) is still populated. The runner rechecks its identity, cgroup and executable hash before execution.
3. **Expire and clean up.** Each rule depends on a timed protocol set. On exit the launcher removes the grant. After interruption, `--reap` reconciles recorded transactions once the corresponding cgroups disappear.

`describe()` checks protocols, timers and rule handles. It does not independently compare the returned cgroup, address or port with the signed request. `inspect()` compares saved fingerprints at specific checkpoints. A later mismatch can stop a new launch, but the check cannot prevent a firewall change or undo traffic already sent.

## What remains for Goal 2

The launcher currently writes nftables rules for every grant. Linux [checks `CAP_NET_ADMIN`](https://github.com/gregkh/linux/blob/v7.3.9/net/netfilter/nfnetlink.c#L650-L666) for firewall administration through Netfilter netlink. Restricting access to the `nft` executable alone would leave that authority intact.

The open question is how to reserve rule updates for a trusted component that verifies owner approval. Recovery needs separate authorization so that a root job cannot use it to turn off the guard. The [acceptance tests](#acceptance-tests) cover both rejection and recovery.

## Proposed relay for one TCP stream

A relay could keep firewall rules fixed for clients that can use a byte stream. As in [Qubes ConnectTCP](https://doc.qubes-os.org/en/latest/user/security-in-qubes/firewall.html#opening-a-single-tcp-port-to-other-network-isolated-qube), the client would receive access to one service. This proposal covers a narrower use case than today's TCP and UDP grants.

```mermaid
flowchart TD
    A["Owner signature"] --> B{"Valid and unused?"}
    B -->|No| X["Refuse to start"]
    B -->|Yes| C{"Job isolated and relay ready?"}
    C -->|No| X
    C -->|Yes| J["Job with no direct network access"]
    J <-->|Private stream| R["Temporary relay"]
    R <-->|TCP| P["Approved IPv4 address and port"]
```

- **Approve once.** Bind the signature to the job, executable, arguments, privileges, endpoint, deadline, boot, policy version and network attachment. Reject replay with a single-use nonce.
- **Keep the socket in the relay.** Allow application egress only from the protected relay role. Isolate the job from inherited sockets, shared proxies and other jobs' streams. Accept only the signed numeric IPv4 address and TCP port. Reject DNS names, UDP and broader requests.
- **Revoke.** Close both ends on exit, withdrawal, expiry or network change. Invalidate grants before traffic resumes after sleep. Enforcing a hard deadline if the relay stalls requires independent packet enforcement.

[The loopback experiment](tests/test_1.py) adds a test-only seccomp filter, exchanges four bytes each way and checks closure at both ends. Its timer starts after the reply. It leaves signed approval, a stalled relay and host-root resistance untested.

## Proposed boot policy

The internal `--boot` path checks for PID 1 as the parent, an invocation ID and a root-owned opt-in file. It does not verify a signed boot policy. The following design would make a trusted one-shot loader responsible for verifying and installing the policy before networking becomes usable.

```mermaid
flowchart TD
    A["Full boot"] --> B{"Components, signature and version valid?"}
    B -->|No| X["Keep networking disabled"]
    B -->|Yes| C{"Default deny and access controls verified?"}
    C -->|No| X
    C -->|Yes| D["Start required link services with zero grants"]
```

Only a full verified boot would activate a staged, owner-signed policy. Protect the verification keys and minimum accepted version against replacement or rollback. Authorize recovery separately. [Service ordering](https://systemd.io/NETWORK_ONLINE/) alone cannot enforce this if the loader fails or never runs.

## Research leads for Goal 1

Start with a small SELinux module on top of Fedora's defaults to avoid maintaining a fork of the distribution policy. Evaluate AppArmor separately. [SELinux](https://github.com/gregkh/linux/blob/v7.3.9/security/selinux/hooks.c#L8037-L8041) and [AppArmor](https://github.com/gregkh/linux/blob/v7.3.9/security/apparmor/lsm.c#L2648-L2652) are [mutually exclusive on this kernel](https://github.com/gregkh/linux/blob/v7.3.9/security/lsm_init.c#L173-L184).

### SELinux on Fedora

- **Reduce existing permissions.** Since [SELinux userspace 3.6](https://developers.redhat.com/articles/2025/06/04/how-selinux-deny-rules-improve-system-security), a [CIL `deny` rule](https://github.com/SELinuxProject/selinux/blob/3.11/secilc/docs/cil_access_vector_rules.md#deny) can subtract permissions from existing `allow` rules at policy build time. With Fedora's targeted policy in enforcing mode, test whether only the approved component retains firewall administration rights. Check the resulting permissions of unconfined domains and services that can act on behalf of root.
- **Protect the loaded policy.** In [Fedora's policy](https://github.com/fedora-selinux/selinux-policy/blob/v45.34/policy/modules/kernel/selinux.te#L63-L88), `secure_mode_policyload` can block live policy reloads, boolean changes and switching out of enforcing mode. Rehearse [recovery](https://access.redhat.com/kb/7047896) in a disposable VM before testing the lock.

### AppArmor alternative

Load enforcing profiles before evaluating [`lock_policy`](https://github.com/gregkh/linux/blob/v7.3.9/security/apparmor/lsm.c#L2032-L2039). The kernel [rejects profile loads, replacements and removals](https://github.com/gregkh/linux/blob/v7.3.9/security/apparmor/policy.c#L1004-L1016) until reboot. Tasks [outside profile coverage](https://docs.kernel.org/admin-guide/LSM/apparmor.html) remain unconfined.

### What to test before adopting Goal 1

Both locks protect the loaded security policy. Neither locks nftables automatically. Test explicit access controls on the firewall and on the component that authorizes changes. Check whether host root can change routes, restart the loader, modify service definitions, open raw sockets, impersonate the relay or obtain unapproved forwarding through a shared service. Repeat after a distribution policy update and reboot. Record exceptions, broken services and recovery work to judge whether the design is affordable to maintain.

## Acceptance tests

Use a [disposable VM with console recovery](README.md#network-lab-procedure). Confirm the test endpoints work before activation. Observe external traffic outside the guest and check loopback at listeners inside each network namespace. These are expected outcomes. The automated suite does not verify live firewall behavior.

| Stage | Pass condition |
| --- | --- |
| Current guard, no grant | Ordinary and root jobs cannot reach the test listener over the guarded IP path. |
| Current guard, LAN-only grant | Only the approved job reaches TCP port 8080 on the test host. Another job under the same UID, a second port, UDP and a public IPv4 endpoint remain blocked. |
| Current guard, expiry | Outgoing packets stop matching after expiry, including those on an established connection. Test with the guard still installed. Trial rollback removes the entire guard. |
| Independent operation, planned | The guard enforces its baseline without the client or sandbox. The sandbox runs without either network component. When the guard is inactive or cannot be verified, the client reports the failure without launching the job or changing the host policy. |
| Policy composition, planned | Under the default host policy, a LAN-only sandbox and an Internet-only grant permit no off-host connection. Ending the grant leaves the guard active. |
| Independent host settings, planned | Check all eight combinations of Internet, LAN and host loopback permissions without grants. Changing one choice leaves both others unchanged for ordinary and root jobs. |
| Host loopback, planned | With the default guard policy and no grants, ordinary and root jobs outside the sandbox can reach host loopback listeners. Internet and LAN traffic stays blocked. |
| Offline sandbox, planned | The job and its children cannot create IPv4 or IPv6 TCP or UDP sockets, even with private `lo` up. No open IP socket reaches them through inheritance or descriptor passing. Local Unix socket pairs still work. |
| Private loopback only, planned | Two processes in one job can communicate over private loopback. They cannot reach another job's listener, the host, the LAN or the Internet. |
| Host loopback exception, planned | Host listeners on `127.0.0.1` and `::1` stay inaccessible even with Internet or LAN access. An explicit exception permits `127.0.0.1` for that job alone. `::1` remains blocked. Repeat with the guard on and off. |
| Goal 2, planned | An unauthorized root attempt to edit or disable the guard fails. The rules remain intact, the listener sees no traffic, and a subsequent approved grant still works. Authorized recovery succeeds. |
| Relay proposal | Replays and cross-job reuse fail. An open stream stops on withdrawal, expiry, relay failure or link change. No traffic resumes under an old grant. |
| Boot proposal | Staging, service restarts and resume leave policy unchanged. Invalid, missing or rolled-back policy keeps networking disabled. A valid boot starts without grants. |
