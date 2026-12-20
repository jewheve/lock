# Network guard

The guard controls which network connections the host permits by default. It covers background services, ordinary applications and programs running as root, including those launched outside `sandbox`. For example, a workstation can keep Internet access blocked all day while allowing one approved job to connect for 20 seconds.

**`lock-guard` is the only network guard.** The [request client](allow-network) submits one job to `lock-guard run`. The guard verifies the live policy, checks the signed approval and manages the timed grant. See the [guard guide](guard/README.md) and [open release gates](guard/ACCEPTANCE.md).

## IPv6 policy

The project and all its tools are designed for IPv4 only. The default policy denies inbound and outbound IPv6 traffic, including replies and loopback (`::1`). Internet, LAN and loopback permissions apply only to IPv4. No job grant authorizes IPv6.

| Tool | Current enforcement |
| --- | --- |
| `allow-network` | Rejects IPv6 destinations. All packet filtering belongs to `lock-guard`. |
| `lock-guard` | The active [engine](guard/engine.nft) drops IPv6 first in both host hooks. Tracked replies, owner rules, loopback and grants cannot override these drops. |
| `sandbox` | Both CLI and GUI deny creation of `AF_INET6` sockets before the program runs. Descendants inherit the filter. The generated resolver file contains only IPv4 servers. |

The standalone guard covers local input and output in its network namespace. The owner controls forwarded packets separately. Only `sandbox --network host` shares the host network. Offline mode denies new IPv4 and IPv6 sockets. Loopback mode uses a private IPv4 loopback interface. Its socket filter cannot revoke a socket passed by another process, for example through GUI IPC. Use an active guard for host-wide packet filtering.

## Responsibilities

| Component | Responsibility | Dependency |
| --- | --- | --- |
| `lock-guard` | Enforce the host policy, verify approval for exceptions, and apply and revoke temporary grants. | Can enforce the baseline without the grant client or sandbox. |
| `allow-network` | Request a temporary exception for one job and present its scope for approval. | A live grant requires an active, verified guard. Preview works offline. The trusted signer uses `lock-guard approve`. |
| `sandbox` | Restrict one program and its children, including their access to the network. | Can run independently. Its restrictions still apply to an approved job. |

If the guard is inactive or its state cannot be verified, the client must explain why it cannot proceed and stop before launching the program. Requesting a grant must never activate the guard or change the host defaults. The guard keeps enforcing its policy when the client exits.

## Planned host policy

For IPv4, the owner can choose the default for Internet, LAN and host loopback independently. Each choice applies to ordinary users and root alike. Changing one leaves the other two unchanged.

| Traffic | Default | Scope |
| --- | --- | --- |
| Internet | Deny | Connections to public destinations outside the configured local networks. |
| LAN | Deny | Connections to devices on the configured local networks. |
| Host loopback (`lo`) | Allow | Connections to services on the same host. |

For example, a workstation can allow LAN printers and local services while blocking Internet access. A different host can allow Internet access while denying both LAN and host loopback. These are policy examples. The current configuration format has no switches for these choices.

An allowed category is available without a grant, subject to other controls. A denied category stays blocked unless the guard authorizes a scoped exception. Expiry removes only that exception. A grant never changes another job's permissions. Allowing outbound connections does not open inbound services or enable forwarding.

The [sandbox loopback policy](ARCHITECTURE.md#loopback-policy) is separate. Currently `--network host` includes host loopback where the firewall permits it. Separate loopback authorization is planned. Permission inside the sandbox cannot override a host denial.

### Host connections and replies

For IPv4, the standalone guard enforces the host defaults in `OUTPUT` and leaves inbound decisions to the existing firewall. If that firewall admits an SSH connection to the host, the guard must allow tracked replies to the client. An SSH connection initiated by the host still follows the destination policy.

Use [connection tracking direction](https://manpages.debian.org/trixie/nftables/nftables.8.en.html#CONNTRACK_EXPRESSIONS) to distinguish replies from host-initiated traffic. A blanket exception for established connections would let a host-initiated flow outlive its grant. Check the grant on every outgoing packet that depends on it.

### Forwarding policy

The owner selects the `FORWARD` policy. Table ownership covers the forwarding chain inside `inet lock_guard`. Rules in other tables remain under their own managers. In [Test 2](guard/VALIDATION.md), a separate UID 0 process could edit and flush the control chain. The protected chain rejected both operations. The grant mechanism adds timed elements used only by OUTPUT.

**Acceptance tests for the standalone guard**

- Verify that IPv6 traffic is blocked in both directions before, during and after an IPv4 grant. Check `::1` separately.
- Verify that inbound SSH over IPv4 works for a new session and one tracked before activation. When a separate outbound grant expires, its traffic must stop while SSH continues.
- Configure one allowed and one denied forwarding path. Verify that both keep their behavior through activation, grant issuance and expiry.
- Verify that unauthorized changes to `FORWARD` fail even as root and that an owner-approved change succeeds.

## Threat model

Assume an attacker controls an application and may gain host root. The kernel and the components enforcing policy must remain trustworthy. The owner keeps the signing key outside the attacker's control.

**Goal 2 is the adopted scope.** Enforce the selected policy even after a process gains root. Reject unauthorized attempts to edit, flush or disable the firewall, including commands already embedded in malware. Gaining root alone must neither expand nor revoke an existing grant. The standalone build has [limited evidence for direct changes](guard/VALIDATION.md). General host administration, secure boot, privilege transitions and key protection still require independent controls and tests.

Under Goal 2, a reachable local proxy with its own grant may still forward traffic for another program. Services that forward requests need their own authorization checks.

**Goal 1 remains undecided.** I will study whether the guard can prevent deliberate bypass by host root, including requests delegated to another service. This broader guarantee is outside the current acceptance criteria.

Neither goal prevents a compromised job from sending sensitive data to an approved destination. File access, message contents and non-IP communication such as Unix sockets are outside the guard's scope. See the [attack scenarios](ARCHITECTURE.md#network-threat-model) and [research notes](ARCHITECTURE.md#research-leads-for-goal-1).

## Current implementation

Each signed grant covers one non-root job and its children, one TCP or UDP destination and a lifetime of 10–7200 seconds. It grants no access to other jobs under the same user. Expiration removes only the temporary exception. The signed host policy continues to apply. See [how a grant works](ARCHITECTURE.md#how-a-grant-works).
