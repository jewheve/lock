# Release gates

Review snapshot, 20 December 2026. Only a **PASS** with recorded evidence closes a gate. A skip, a timeout, a mocked transport or a missing prerequisite never counts. No production claim until every applicable gate passes. A signed policy authorizes one host and revision. Trust the kernel, boot chain, service manager, owner key provisioning and installed verifier.

| Gate | Required evidence |
| --- | --- |
| A. Offline correctness | Unit tests, real SSHSIG round trips, malformed inputs, wrong key and role, tamper, rollback, expiry, duplicate requests, interrupted writes and wire format. Test the installed layout in a temporary root. |
| B. Safe preparation | Installation alone leaves live rules and unit activation unchanged. Invalid packages never reach the host firewall. The native policy compiles in an empty network namespace. Failure to recognize ownership flags, cgroup v2 or a stable round trip blocks activation. |
| C. Ownership | A disposable namespace shows an orphan, successful adoption, stable handle and exclusive owner. A separate administrator cannot change the table. A control table is mutable. Closing the last reference removes ownership without removing the persistent table. |
| D. Process lifetime | A real systemd socket keeps the same cookie and port ID across worker exits, idle periods, signals, daemon reload and re-exec. No project process remains idle. Any loss of identity refuses a grant. |
| E. Traffic | External observations of fresh and pre-existing inbound IPv4 SSH, denied host TCP/UDP for root and user, IPv4 loopback and LAN choices, a permitted and a denied forwarding path, and unchanged unrelated tables. Verify IPv6 denial in both directions with and without an IPv4 grant. Check `::1` locally. |
| F. Grants | Verify one job and its children, denied sibling, wrong destination and port, expiration during established traffic, replay, two concurrent admissions, launcher interruption and no change to forwarding. A request never initializes the network service. |
| G. Boot and trust | Offline recovery rehearsed. On a verified boot, missing state, a substituted key or program, stale revision and any installation error prevent network startup. Prove the manager, its control interfaces and grant cgroups cannot be taken over by untrusted UID 0 processes. |
| H. Portability | Repeat C–G inside a VM and on a test host, recording exact kernel, systemd, nft and distribution policy. Exercise the actual VM and firewall managers in use. Require separate evidence for SELinux and AppArmor. |

Record date, machine type, versions, exact policy digest, test identifier, observed result, packet evidence and reviewer. Use disposable systems with console access. Never run administrative interference tests on a working firewall. Exercise the installed `jail -a` client with network protection both active and inactive.
