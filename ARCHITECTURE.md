# Proposed system architecture

**Proposal for review.** The [README](README.md) covers the commands available today. The diagrams below show how a future version could separate boot policy from temporary network access.

## Where lock runs

Both commands can run inside a Linux VM or directly on Linux. Inside a VM, they add controls within the guest. The hypervisor still provides the boundary between the guest and the host. Running without a VM relies on the local kernel and its security policy. Neither command replaces a VM.

| Deployment | Scope of the local controls | What remains outside their scope |
| --- | --- | --- |
| Inside a VM | Processes in the guest and IP traffic covered by the guest's guard | The hypervisor, host and other guests |
| Directly on Linux | Processes on that system and IP traffic covered by its guard | A compromise of the kernel or an unrestricted administrator who controls enforcement |

Choose either command independently or compose them. `sandbox` restricts what a program can access locally. `allow-network` requests a temporary network grant for a job. With `allow-network … sandbox …`, the job also runs under the sandbox restrictions. Running `sandbox` alone leaves the existing IP policy in effect.

## What would change

| Control | Current implementation | Proposed design |
| --- | --- | --- |
| Baseline | An administrator activates the [guard](allow-network) separately. | A trusted boot stage installs and verifies a default-deny policy before networking starts. |
| Grants | Each approved job adds timed nftables state and rules tied to its systemd cgroup. | A temporary relay enforces a signed grant within a fixed policy. Granting access requires no runtime nftables edits. |
| Administration | The guard trusts the administrator, who can remove it. | A confined administrator can stage an owner-signed policy for the next verified boot. The active policy stays in force. |

The current launcher needs runtime write access to nftables. Removing that access today would break grants. The proposed relay, boot verification and administrative restrictions require implementation and testing.

## Proposed network policy

Deny application traffic by default, including traffic from services and elevated package managers. Keep public Internet access separate from local access. A public grant must exclude local networks. A local-only grant must authorize just the specified peer, protocol and port. Only the owner can approve a grant.

## Policy lifecycle

```mermaid
flowchart TD
    Policy["Signed policy for the next boot"] --> Verify{"Signature and version valid?"}
    Verify -->|No| Closed["Keep networking disabled"]
    Verify -->|Yes| Load["Install default-deny rules"]
    Load --> Check{"Rules and access controls verified?"}
    Check -->|No| Closed
    Check -->|Yes| Ready["Start required network services"]
    Ready --> Idle["No active job grants"]
```

1. **Stage.** Sign the policy, its version and the identities of the trusted components. Protect the verification keys and minimum accepted version against replacement or rollback. Staging a change leaves the current session untouched.
2. **Boot.** A short-lived loader applies the baseline before any network path becomes usable, including early boot networking. A failed or skipped check must leave connectivity disabled. Neither Python command needs to run at boot. The design adds no permanent lock daemon.
3. **Restrict administration.** A mandatory access control policy enforced by a mechanism such as SELinux must restrict who can change the firewall, restart the loader, alter service definitions, control routing, open raw packet sockets or impersonate the relay. Preserve only the infrastructure traffic needed to maintain the link. Keep shared resolvers and proxies from forwarding requests for unapproved jobs.
4. **Recover.** Require a separately authorized recovery path. A full verified boot starts with an empty set of grants. Suspend, resume and a userspace restart must never activate a staged policy.

## First proposed grant type

Start with one TCP destination and port. The application gets a private stream to a short-lived relay. The fixed firewall allows this traffic only from a protected relay role. Only the relay holds the outbound socket. The application has no direct route to the network in this mode.

```mermaid
flowchart TD
    Request["allow-network request"] --> Verify{"Valid owner approval?"}
    Verify -->|No| Stop["Refuse to start the job"]
    Verify -->|Yes| Gate{"Job isolation and relay ready?"}
    Gate -->|No| Stop
    Gate -->|Yes| Job["Job with optional sandbox"]
    Job <-->|Private stream| Relay["Temporary relay"]
    Relay <-->|Fixed firewall policy| Peer["Approved TCP endpoint"]
```

- **Approve once.** Bind approval to the job, executable, arguments, privilege level, destination, port, protocol, deadline, boot, policy version and current network attachment. Use a fresh nonce and reject replays. Calling the command under the owner's UID must never count as approval.
- **Confine the job.** Apply network restrictions independently of the optional filesystem and process sandbox. Block inherited network sockets, unrelated control channels and cross-job reuse. If any requested restriction fails, stop before executing the application.
- **Revoke.** Close the relay and all references to its sockets when the job ends, approval is withdrawn, the deadline passes or the network changes. Invalidate grants before traffic resumes after sleep. A strict cutoff requires an independent check on the packet path if a stalled relay could keep forwarding.

This first design covers stream clients that can use a relay. General Internet access, UDP and transparent support for arbitrary applications require separate designs. Unsupported requests must fail closed.

## Trust boundary and acceptance tests

If the entire guest is untrusted, enforce egress outside it at a trusted virtual switch or gateway that controls every exit. Per-job enforcement there requires an independently identified channel for each job. A shared source address identifies neither the process nor its approval.

Before relying on the design, observe traffic from outside the system under test in both deployment modes.

- With no grant, verify that ordinary applications, services and confined UID 0 jobs cannot send application traffic.
- Approve one job. Verify that a second process under the same UID cannot use its connection or reach another destination through it.
- Repeat with an established connection across expiry, relay failure, a network change and suspend. Check the first packet after resume.
- Stage a policy update. Verify that it has no live effect, that a valid version takes effect only at the next verified boot and that a missing, invalid or rolled-back policy leaves networking disabled.

## Design references

- [nftables table ownership and persistence](https://netfilter.org/projects/nftables/manpage.html)
- [systemd service lifecycle](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) and [stream forwarding](https://www.freedesktop.org/software/systemd/man/latest/systemd-socket-proxyd.html)
- [SELinux policy hardening](https://access.redhat.com/kb/7047896) and [boot component verification](https://systemd.io/ROOTFS_DISCOVERY/)
