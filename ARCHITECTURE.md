# How lock controls a job

`sandbox` limits local access. `allow-network` grants temporary network access. Use them independently or [combine them](README.md#network-lab-procedure) as `allow-network … sandbox …`. **The TCP relay and verified boot policy are proposals.**

## Current boundaries

| Command | What it controls | What remains accessible |
| --- | --- | --- |
| [`sandbox`](sandbox) | Bubblewrap isolates files and processes. Startup checks verify confinement and the selected seccomp filter. | The system's IP network, including loopback where permitted. GUI mode also exposes Wayland. |
| [`allow-network`](allow-network) | A separately activated, system-wide nftables guard denies IP traffic by default. Timed rules allow IPv4 egress based on the socket's cgroup v2 membership. | The account's normal file access unless sandboxed. `--root` gives a package manager full administrative authority. |

Both commands trust the local kernel and administrators, whether on standalone Linux or inside a VM. In a VM they control only the guest. If the guest is untrusted, enforce egress externally on every exit. Per-job enforcement needs independently identified channels. A shared guest IP cannot identify a job.

### How a grant works

The grant `-l 10.0.0.20 --only --protocol tcp --port 22` permits one LAN address and port. **Omit `--only` and the grant includes public IPv4 TCP on any port.**

1. **Approve.** The owner signs the command, identity, executable hash, network scope, lifetime and guard generation. For a sandboxed job the hash covers the launcher. It does not pin the files opened later.
2. **Install before execution.** A runner waits in a transient systemd service. The launcher records a pending grant, installs timed rules and reads them back. It releases the runner only after rechecking that the [same cgroup](https://github.com/systemd/systemd/issues/22527) is populated.
3. **Enforce and clean up.** Even established outbound traffic must match a live grant. Established replies have a separate input rule. The launcher removes the rules on exit. After interruption, `--reap` reconciles recorded grants once their cgroups disappear.

Read-back checks protocols, timers and rule handles. The launcher fingerprints rules to detect later changes. It does not independently match the returned cgroup, address and port to the intended grant.

## Proposed relay for one TCP stream

The current launcher needs firewall write access for each grant. A temporary relay could remove that requirement for stream-aware clients. Like [Qubes ConnectTCP](https://doc.qubes-os.org/en/latest/user/security-in-qubes/firewall.html#opening-a-single-tcp-port-to-other-network-isolated-qube), it would expose one service to an isolated client.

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

- **Approve once.** Bind the signature to the job, executable, arguments, privileges, endpoint, deadline, boot, policy version and network attachment. Reject replay with a single-use nonce. The owner's UID alone grants nothing.
- **Keep the socket in the relay.** Fixed rules permit application egress only from the protected relay role. The relay connects only to the signed numeric endpoint. Even without `sandbox`, isolate the job from inherited sockets, shared proxies and other jobs' streams. Reject DNS names, UDP and broader requests. Any future public-only grant must exclude local networks.
- **Revoke.** Close both ends on job exit, withdrawal, expiry or network change. Invalidate grants before traffic resumes after sleep. A hard deadline needs independent packet enforcement if the relay stalls.

## Proposed boot policy

The existing internal `--boot` path loads rules without verifying a signed boot policy. A trusted one-shot loader must verify and apply the policy before any network path becomes usable, including early boot.

```mermaid
flowchart TD
    A["Full boot"] --> B{"Components, signature and version valid?"}
    B -->|No| X["Keep networking disabled"]
    B -->|Yes| C{"Default deny and access controls verified?"}
    C -->|No| X
    C -->|Yes| D["Start required link services with zero grants"]
```

Only a full verified boot may activate a staged, owner-signed policy. Protect verification keys from replacement and the minimum accepted version from rollback. Authorize recovery separately. [Service ordering](https://systemd.io/NETWORK_ONLINE/) alone cannot enforce this if the loader fails or never runs.

Mandatory access controls must prevent administrators and services from modifying the firewall, restarting the loader, changing routes or service definitions, opening raw sockets or impersonating the relay. Shared services must never forward unapproved requests.

## Acceptance tests

Use a [disposable VM with console access](README.md#network-lab-procedure). Observe packets externally. Repeat on isolated hardware to verify standalone behavior.

| Stage | Expected result |
| --- | --- |
| Current guard | Only the approved job reaches the example endpoint. Another job under the same UID, other ports, UDP and public IPv4 remain blocked. No application traffic leaves before approval or after expiry, even on established connections. |
| Relay | Replays and cross-job reuse fail. An open stream stops on withdrawal, expiry, relay failure or link change. No traffic resumes under an old grant. |
| Boot | Staging, service restarts and resume leave policy unchanged. Invalid, missing or rolled-back policy keeps networking disabled. A valid boot starts without grants. |
