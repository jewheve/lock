# How jail controls a job

The project targets IPv4 only. The [IPv6 policy](NETWORK.md#ipv6-policy) denies inbound and outbound IPv6 by default. All network permissions below apply only to IPv4.

## One command with separate privileges

**The sandbox and network protection work independently.** `jail -a` sends requests to a private helper that manages the [host policy](NETWORK.md) and the grant lifecycle.

- [`jail`](jail) confines one program and its children. Each job starts offline. The user can request private loopback or shared host IPv4 without changing firewall rules.
- The kernel enforces the [host defaults](NETWORK.md#planned-host-policy) for Internet, LAN and host loopback, including for jobs outside the sandbox. The network service owns firewall changes and validates exceptions. It can enforce its policy without a grant client.
- [`jail -a`](jail) requests a signed, time-limited exception for one job. The client must refuse to launch that job if the network service is inactive or cannot verify its policy. The client can preview a request offline. Signing happens separately on the trusted signer.

**When combined, both policies must permit a connection.** A grant adds no connectivity to an offline sandbox. Separate LAN and Internet controls remain planned. If the sandbox detects that a required grant is missing, it should direct the user to `jail -a`. Detection is only a hint. It must never authorize traffic, widen a request or silently request a grant.

## Loopback policy

| Sandbox option | Network namespace | New IP sockets | Host DNS servers |
| --- | --- | --- | --- |
| `--network offline` (default) | Private | Denied | Hidden |
| `--network loopback` | Private | IPv4 loopback only | Hidden |
| `--network host` | Host | IPv4 TCP and UDP under host policy | Up to three IPv4 addresses |

[Bubblewrap configures private loopback](https://github.com/containers/bubblewrap/blob/v0.12.0/network.c#L137) when it creates a new network namespace. The launcher also denies IP socket creation with seccomp in offline mode and probes both families before exec. Local Unix stream socket pairs still work. If setup fails there is no fallback to host networking.

A filter on socket creation cannot revoke an existing descriptor. The CLI closes unrelated descriptors and blocks creation of Unix sockets. GUI mode deliberately exposes a Wayland socket. Its peer may pass descriptors and must be trusted. Host mode currently includes host loopback if permitted by the firewall. Independent host-loopback exceptions and LAN/Internet selection remain future work.

## Sandbox threat model

Assume an attacker controls a program running as an ordinary user and any children it starts. The goal is to protect the rest of the user's files and session from those processes and reduce their opportunities to gain privileges.

For example, a document reader gets a [read-only copy](README.md#share-selected-files) of each selected file. The launcher checks all destinations for conflicts with system paths, the selected bundle and other inputs before opening any source. It interprets destinations only in the sandbox. It pins each regular file without following symlinks and copies the observed length in chunks into a memory file. A short copy, unexpected extra data or a change in the file metadata checked by the launcher stops the launch. The launcher seals and rewinds the copy before handing it to Bubblewrap. The reader can still send the copy to any destination the network policy permits.

The launcher rejects root. Before starting the program, it checks that the user and group IDs match the caller's nonzero IDs, that the process has dropped its capabilities and that [`no_new_privs`](https://docs.kernel.org/userspace-api/no_new_privs.html) and the selected seccomp filter are active. If a check fails, the program never starts.

**Root workloads are outside this model.** The sandbox relies on a trusted kernel and host administrator. It offers no containment guarantee after an attacker gains host root. The network service rejects root jobs.

### Sandbox design principles

Minimize what each job can learn about the host as well as what it can change. Even read-only access can reveal the distribution, installed applications, fonts or local trust settings. The goal is to reduce fingerprinting and the attack surface. A shared kernel still exposes information about the host.

- **Deny access by default, including reads.** For each exception, name the feature that needs it, what becomes visible and how to test that unrelated resources stay hidden.
- **Prefer consistent defaults across hosts.** Generate a sandbox identity for programs that need a user name. Set a minimal environment and a predictable time zone. Keep host accounts, DNS settings, certificates and font configuration out of jobs that do not need them.
- **Expose the smallest working set.** Prefer the selected executable, helpers, libraries and resources over entire system directories. A dependency scan or a request observed at runtime can suggest an exception. Only the trusted caller can authorize more access.
- **Keep permissions independent.** Start offline with temporary storage. Selecting a file, opening a window or choosing a less restrictive isolation level must never implicitly grant network, persistent storage or hardware access.
- **Fail closed.** If the launcher cannot enforce the requested limits, stop before execution and explain why. Keep enforcement simple enough to review and test.

**Current limits.** The [launcher](jail) still exposes several read-only trees under `/usr`, including `/usr/share`. It generates a private `/etc`. Only host networking imports IPv4 resolver addresses and the host CA bundle, which may include locally installed roots. GUI mode exposes `/etc/fonts` when present. The [roadmap](ROADMAP.md#reducing-host-exposure) describes how to narrow this access.

## Network threat model

Assume an attacker can run code as host root (UID 0 in the initial user namespace). The owner controls a separate signing key.

**Goal 2 — Block unapproved traffic and direct firewall changes (adopted).** Review the network service against this goal. The [firewall's policy](NETWORK.md#threat-model) applies equally to root. Under the default policy, Internet and LAN access require a temporary grant through `jail -a`. An unauthorized attempt to edit the rules, flush the firewall or turn off the network service must fail. A determined root attacker may still find an indirect way around the policy.

**Goal 1 — Prevent deliberate bypass by host root (adoption undecided).** This broader goal would require blocking traffic outside the policy and approved exceptions even when an attacker knows the design and acts through another process. A local design assumes a trusted kernel and must protect its enforcement and boot paths. I will [study its feasibility](#research-leads-for-goal-1) before deciding whether to adopt it.

We chose Goal 2 because we expect it to address a large share of likely attacks at a lower cost to build and maintain than Goal 1. This is a judgment about the scenarios below. We haven't measured attack coverage.

| Scenario | Expected under Goal 2 with the default policy |
| --- | --- |
| A compromised program tries to call home, then gains root and retries. | Block both attempts unless the job has a grant. |
| Malware arrives with instructions to turn off the firewall before connecting. | Reject the change and keep blocking traffic. The malware needs no live operator to try this. |
| A job gains root while it already has a permitted connection. | Keep the same destination, protocol and lifetime limits. A change of UID alone does not revoke the grant. |
| An attacker persuades a service to send traffic outside the job's grant. | This indirect path may still work under Goal 2. Goal 1 would require blocking it. |

Both goals limit where and when a job can communicate. A compromised job can still send malicious data over a permitted connection.

If the kernel or the entire guest is untrusted, enforce restrictions independently on every network exit. A shared guest IP alone cannot identify individual jobs.

## Current boundaries

The [fixed engine](network/engine.nft) and signed owner policy govern the host network namespace. The owner chooses forwarding rules. The network service verifies its table, socket and active policy before admitting a job. [Test 2](network/VALIDATION.md) documents the limits of protection against privileged processes.

### How a grant works

1. `jail -a` parses the [request](README.md#preview-a-network-grant-without-privileges). A preview ends locally. A live request replaces the client process with the private network helper, using local administrative authentication when needed.
2. The network service verifies its status and starts a waiting service for the non-root account. The trusted signer reviews the job's arguments, working directory, resolved executable path, digest, identity, cgroup, endpoint, lifetime, host, boot and policy. For a sandboxed job, the digest covers the sandbox launcher.
3. The network worker verifies the signed approval, consumes it once and inserts a timed element into the TCP or UDP set. The network service opens the launch gate only after readback and another cgroup check. The runner rechecks identity and hashes the same descriptor it executes. It checks a conservative boot-clock deadline again after hashing. Script interpreters require a readable descriptor across exec.
4. The network service requests early removal on exit. Kernel expiry limits the exception if cleanup fails. No request installs the baseline, changes forwarding or activates an inactive policy.

## What remains for Goal 2

Protect the service manager, verifier, signing keys and owner socket independently. Recovery and boot integrity still require [deployment evidence](network/ACCEPTANCE.md).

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

[The loopback experiment](tests/test_1.py) uses the default offline sandbox, exchanges four bytes each way and checks closure at both ends. Its timer starts after the reply. It leaves signed approval, a stalled relay and host-root resistance untested.

## Proposed boot policy

The boot service verifies a staged, signed policy before the configured network manager starts. A trusted boot chain must also protect the verifier and prevent earlier network activation. The following diagram describes that target.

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

### What to test when assessing Goal 1

Both locks protect the loaded security policy. Neither locks nftables automatically. Test explicit access controls on the firewall and on the component that authorizes changes. Check whether host root can change routes, restart the loader, modify service definitions, open raw sockets, impersonate the relay or obtain unapproved forwarding through a shared service. Repeat after a distribution policy update and reboot. Record exceptions, broken services and recovery work to judge whether the design is affordable to maintain.

## Acceptance tests

Use a [disposable VM with console recovery](README.md#network-lab-procedure). Confirm the test endpoints work before activation. Observe external traffic outside the guest and check loopback at listeners inside each network namespace. These are expected outcomes. The isolated packet and boot labs cover a subset of these cases.

| Stage | Pass condition |
| --- | --- |
| Current network policy, no grant | Ordinary and root jobs cannot reach the test listener over the protected IP path. |
| Current network policy, LAN-only grant | Only the approved job reaches TCP port 8080 on the test host. Another job under the same UID, a second port, UDP and a public IPv4 endpoint remain blocked. |
| Current network policy, expiry | Outgoing packets stop matching after expiry, including those on an established connection. Test with the network service still installed. |
| Independent operation | The network service enforces its baseline without the client or sandbox. The sandbox runs without either network component. When the network service is inactive or cannot be verified, the client reports the failure without launching the job or changing the host policy. |
| Policy composition, planned | Under the default host policy, a LAN-only sandbox and an Internet-only grant permit no off-host connection. Ending the grant leaves the network policy active. |
| Independent host settings, planned | Check all eight combinations of Internet, LAN and host loopback permissions without grants. Changing one choice leaves both others unchanged for ordinary and root jobs. |
| Host loopback, planned | With the default network policy and no grants, ordinary and root jobs outside the sandbox can reach host loopback listeners. Internet and LAN traffic stays blocked. |
| Offline CLI sandbox | The job and its children cannot create IPv4 or IPv6 TCP or UDP sockets, even with private `lo` up. No open IP socket reaches them through inheritance or descriptor passing. Local Unix socket pairs still work. |
| Private loopback only | Two processes in one job can communicate over private loopback. They cannot reach another job's listener, the host, the LAN or the Internet. |
| Host loopback exception, planned | Host listeners on `127.0.0.1` and `::1` stay inaccessible even with Internet or LAN access. An explicit exception permits `127.0.0.1` for that job alone. `::1` remains blocked. Repeat with the network service on and off. |
| Goal 2, full acceptance test pending | An unauthorized root attempt to edit or disable the network service fails. The rules remain intact, the listener sees no traffic, and a subsequent approved grant still works. Authorized recovery succeeds. |
| Relay proposal | Replays and cross-job reuse fail. An open stream stops on withdrawal, expiry, relay failure or link change. No traffic resumes under an old grant. |
| Boot proposal | Staging, service restarts and resume leave policy unchanged. Invalid, missing or rolled-back policy keeps networking disabled. A valid boot starts without grants. |
