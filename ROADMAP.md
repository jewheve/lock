# Roadmap

Both features are proposals. The [sandbox guide](README.md#try-the-sandbox) and [guard guide](guard/README.md) describe what works today.

## Three sandbox isolation profiles

Start every new job with the strongest isolation by default. If an application has trouble running, the user can stop it, review what would change and launch it again with a less restrictive profile.

| Proposed profile | When to use it | Scope |
| --- | --- | --- |
| Strict (default) | Any launch without an explicit selection | Apply the tightest tested restrictions for the selected mode. |
| Balanced | An application needs a specific feature unavailable in Strict | Allow a small, documented set of additional system calls or resources. |
| Compatibility | A known limitation remains in Balanced | Allow a wider, reviewed set of interfaces while preserving the protections below. |

Choose the exact differences using reproducible application failures. Document which application needs each exception, what it exposes and how to test it.

### Changing profiles

1. Let the user end the entire job, including child processes. Confirm it has stopped before retrying.
2. Show the additional permissions and any changes to resource limits. A crash or an error message from the application must never trigger an automatic retry.
3. Require an explicit choice to retry with weaker isolation. Run the application in a fresh sandbox. A later launch without a selection returns to Strict.

Keep [network mode](ARCHITECTURE.md#loopback-policy), GUI access and file selection independent of the profile. In every profile, keep networking offline by default, hide the caller's home directory, refuse root and check confinement before starting the application. A new job that needs a [signed network grant](ARCHITECTURE.md#how-a-grant-works) must obtain its own approval.

**Acceptance tests** should cover a failed launch with no automatic fallback, a manual retry with no surviving children, and a return to Strict on the next ordinary launch. Test the shared protections and each documented exception in all three profiles.

## Guard installation and diagnostics

Make the guard easy to install through a Linux package manager. The package name is undecided. The longer-term goal is inclusion in distribution repositories.

### Installation experience

| Stage | What the user should see |
| --- | --- |
| Installation | A summary of dependency checks and any issues, with instructions for reviewing the results later. Support unattended installs and leave the live firewall, network manager and guard activation unchanged. |
| Host diagnostics | A repeatable check of the [guard requirements](guard/README.md#requirements), file permissions, possible firewall conflicts and network startup ordering. Explain the impact of blocking IPv6. |
| Guided setup | Steps to enroll the host, verify and stage a signed policy, and prepare for recovery. Ask the administrator before enabling the guard for the next boot. |
| After reboot | Separate results for package installation and active guard protection. Point to the relevant recovery steps if activation failed. |

Test kernel features such as nftables ownership and persistence in an isolated environment. Report each check as passed, warning, failed or unverified. Explain the impact, suggest a corrective action and show how to repeat the check. Block activation if a required check fails or remains unverified.

For example, an unattended install might finish without a running systemd manager. Report the package as installed, mark startup ordering as unverified and prompt the administrator to repeat the check on the running host.

### Preparing for distribution repositories

- Make installation paths configurable across executables, clients and service units. Test native packages in disposable VMs.
- Test unattended installation, interrupted setup, upgrades and removal. Preserve enrollment and revision history. An upgrade must keep the owner socket active and flag any [engine change requiring a new signed policy](guard/README.md#upgrading-the-fixed-engine) before switching versions.
- Confirm that fixing a reported problem and rerunning diagnostics updates the result without changing live rules. Track deployment evidence against the [release gates](guard/ACCEPTANCE.md).
