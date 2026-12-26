# Security and reporting

This is an experimental Linux project. Use a disposable VM with an independent console and a tested recovery snapshot for live network tests. Keep sensitive systems and remote servers out of the lab.

## Report a security concern

Use **Security → Report a vulnerability** on GitHub if that option is available. Otherwise, open an issue asking the maintainer for a private contact channel. Keep technical details about unpatched security problems out of public issues.

In private, include the commit, distribution, kernel, relevant tool versions, expected behavior and what you observed. Describe the affected boundary and whether the result was observed in a test, under simulation or on a running system. Remove private keys, approval challenges, credentials, personal data and identifying network details from examples and logs.

## What the project protects

- [Sandbox](ARCHITECTURE.md#sandbox-threat-model) confines ordinary users' programs. The CLI starts offline. GUI jobs trust the Wayland peer. Host mode exposes services and destinations allowed by host policy.
- [Network protection](network/README.md#security-boundary) applies packet policy in the host network namespace. Table ownership depends on a trusted boot, verifier, system manager, cgroups and owner socket. The network service cannot protect a compromised host by itself.
- A signed job authorizes the initial executable, arguments, directory and network exception. Programs can read other files and load code according to their ordinary permissions unless confined separately.

## Resource usage and availability

`jail` does not guarantee host availability or limit traffic volume to permitted destinations. If you need resource quotas or traffic shaping, use external system controls.

The sandbox launcher preserves inherited resource limits except for `RLIMIT_CORE`, which it sets to zero to reduce exposure of process memory. Linux [ignores this limit for core dumps piped to a handler](https://man7.org/linux/man-pages/man5/core.5.html). Check the host's crash reporting policy for sensitive workloads.

See the [release checks](network/ACCEPTANCE.md), [lab evidence](network/VALIDATION.md) and [offline recovery procedure](network/README.md#8-troubleshooting-recovery-and-removal) before evaluating a build.
