# Repeated job approvals

Source review of [jail at 7f22cd0](https://github.com/jewheve/lock/tree/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55). This is a field inventory and a design constraint. The current signer has no saved approval profiles.

## What repeats and what changes

The [job schema](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/policy.py#L169-L192) contains 17 fields. The [launcher](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L593-L647) fills in the actual cgroup and issue time after the waiting process starts.

| Comparison for a repeated command | Signed fields | Count |
| --- | --- | ---: |
| Signing role and approved installation | `domain`, `host`, `policy` | 3 |
| Account and execution details | `uid`, `gid`, `cwd`, `path`, `argv`, `executable` | 6 |
| Network scope | `ip`, `port`, `proto`, `seconds` | 4 |
| Current boot and live request | `boot`, `tag`, `cgroup`, `issued` | 4 |

The first 13 fields can be compared exactly with a previous owner review. The remaining four describe the live instance. A boot ID lasts across jobs in one boot. An issue time can repeat within a second. The worker still needs the entire signed message, the current boot and policy, a populated cgroup and a fresh, unspent tag.

Two identical commands under one UID can be two independent jobs. [The worker reserves the tag before insertion](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L327-L373). A lost receipt is grounds to check the result, never to reuse the approval. The 150-second review deadline is distinct from the 10–7,200-second kernel grant. One grant already covers matching traffic from the job and its children for its lifetime.

## Why a short authorization cache changes the scope

- [Qubes users and developers](https://github.com/QubesOS/qubes-issues/issues/4898#issuecomment-508984532) discussed repeated package downloads and a 100 ms approval window. [The follow-up](https://github.com/QubesOS/qubes-issues/issues/4898#issuecomment-4241034128) highlights that shortening a window cannot identify which program made the next call.
- [polkit](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html) explicitly warns that retained authorization for the same subject and action can outlive changes in request details. [1Password](https://developer.1password.com/docs/ssh/agent/authorization/) documents how the same key can have per-request, terminal, application or account-wide approval. Each choice delegates a different amount of authority.
- [Tailscale's explanation of an SSH reauthentication incident](https://github.com/tailscale/tailscale/issues/16541#issuecomment-3075677117) shows that remembered authorization introduced another credential and a propagation dependency. Saving a reference for comparison alone needs no reusable credential on the host.

## Review limits

Exact argument arrays matter, including order, empty arguments and repeated options. An executable digest covers the initially launched file. [OpenSnitch developers](https://github.com/evilsocket/opensnitch/issues/413#issuecomment-1034282689) discussed the limits of hashing an interpreter. In jail, [descriptor execution](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L673-L693) checks the initial file. A script, configuration file or program loaded later can still change. The digest may describe `jail` itself.

The [offline test source](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/tests/test_goal2.py#L193-L280) covers role confusion, field mutation, same-UID jobs, replay and failed readback with simulated kernel observations. It supplies review cases. This review did not execute them or establish operator intent.
