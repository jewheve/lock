# Network guard

The guard controls which network connections the host permits by default. It covers background services, ordinary applications and programs running as root, including those launched outside `sandbox`. For example, a workstation can keep Internet access blocked all day while allowing one approved job to connect for 20 seconds.

**Standalone review build.** The [new guard](guard/README.md) has its own signed installation flow and a narrow job client, `lock-guard run`. The [combined executable](allow-network) remains a separate lab. Review the [open release gates](guard/ACCEPTANCE.md) before testing either implementation.

## IPv6 policy

The project and all its tools are designed for IPv4 only. The default policy denies inbound and outbound IPv6 traffic, including replies and loopback (`::1`). Internet, LAN and loopback permissions apply only to IPv4. No job grant authorizes IPv6.

| Tool | Current enforcement |
| --- | --- |
| `allow-network` | The active legacy guard drops IPv6 input and output. Its exceptions match only IPv4. |
| `lock-guard` | The active [engine](guard/engine.nft) drops IPv6 first in both host hooks. Tracked replies, owner rules, loopback and grants cannot override these drops. |
| `sandbox` | Both CLI and GUI deny creation of `AF_INET6` sockets before the program runs. Descendants inherit the filter. The generated resolver file contains only IPv4 servers. |

The standalone guard covers local input and output in its network namespace. The owner controls forwarded packets separately. The sandbox shares the host network. Its socket filter cannot revoke a socket passed by another process, for example through GUI IPC. Use an active guard for host-wide packet filtering.

## Responsibilities after the split

| Component | Responsibility | Dependency |
| --- | --- | --- |
| Network guard | Enforce the host policy, verify approval for exceptions, and apply and revoke temporary grants. | Can enforce the baseline without the grant client or sandbox. |
| `allow-network` | Request a temporary exception for one job and present its scope for approval. | A live grant requires an active, verified guard. Preview and signing can work offline. |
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

The [sandbox loopback policy](ARCHITECTURE.md#loopback-policy) is separate. A host that permits `lo` still requires an explicit sandbox exception before a sandboxed job can reach host listeners. Permission inside the sandbox cannot override a host denial.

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

**Current lab warning.** The [combined executable](allow-network) still blocks new inbound SSH and drops forwarded IP traffic by default. Follow the [local VM procedure](README.md#network-lab-procedure).

## Threat model

Assume an attacker controls an application and may gain host root. The kernel and the components enforcing policy must remain trustworthy. The owner keeps the signing key outside the attacker's control.

**Goal 1 is future research.** Prevent deliberate bypass by host root, including requests delegated to another service.

**Goal 2 is the current priority.** Enforce the selected policy even after a process gains root. Reject unauthorized attempts to edit, flush or disable the firewall, including commands already embedded in malware. Gaining root alone must neither expand nor revoke an existing grant. The standalone build has [limited evidence for direct changes](guard/VALIDATION.md). General host administration, secure boot, privilege transitions and key protection still require independent controls and tests.

Under Goal 2, a reachable local proxy with its own grant may still forward traffic for another program. Services that forward requests need their own authorization checks.

Neither goal prevents a compromised job from sending sensitive data to an approved destination. File access, message contents and non-IP communication such as Unix sockets are outside the guard's scope. See the [attack scenarios](ARCHITECTURE.md#network-threat-model) and [research notes](ARCHITECTURE.md#research-leads-for-goal-1).

## What the experimental guard does today

This section describes the legacy combined lab. The [standalone build](guard/README.md) has a distinct boot procedure and a more limited grant interface.

**It trusts host administrators.** Root has no automatic exemption from the packet rules, but an administrator can remove them. The implementation also relies on the local kernel, systemd and routing. Enforcement covers the network namespace of PID 1. Inside a VM it applies to the guest.

| Capability | Current behavior |
| --- | --- |
| Baseline | Drops IP input, output and forwarding by default. Blocks host loopback, IPv6 and new inbound connections. Allows established IPv4 TCP and UDP replies on the configured interface. |
| Grants | Checks a signed job request and associates timed rules with the job's systemd cgroup. Other jobs under the same user receive no grant. |
| Destinations | Supports a single static IPv4 uplink. A grant can cover public IPv4 via the configured gateway, one private LAN address, or both. A port restriction applies only to the LAN address. |
| Transport and lifetime | Allows TCP, UDP or both for 10–7200 seconds. Even established outbound traffic must match a live grant. |
| Integrity and recovery | Compares the live table with recorded state at checkpoints and can reconcile interrupted grants. These checks cannot prevent later changes. |

The current guard requires the owner's public key even if no grants will be issued. The runtime policy does not guarantee protection across reboots. The [implementation notes](ARCHITECTURE.md#current-boundaries) describe rule checks and their limits. The [boot design](ARCHITECTURE.md#proposed-boot-policy) remains a proposal.
