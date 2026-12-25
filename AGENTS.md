# Project rules

- Use English for all changes and commit messages. Support Linux and Wayland only. Security comes first.
- Stay within scope. Read only relevant files. Implement roadmap items only on request.
- Choose the simplest clean solution with minimal dependencies. Challenge it by comparing alternatives against the same requirements until none offers a meaningful improvement. You may ask other agents for independent reviews.

## Changes requiring prior explicit owner approval

- Making large changes or using workarounds. Explain trade-offs and give technical reasons why cleaner alternatives fall short. Effort alone is never enough.
- Implementing extra cleanup. Propose it separately and explain the benefit.
- Weakening isolation, expanding permissions or editing these instructions.

## Security

- Follow [Goal 2](ARCHITECTURE.md#network-threat-model). Block unapproved traffic and unauthorized direct firewall changes, even by host root. Goal 1 is research only.
- Deny by default. Enforce least privilege and fail closed. Preserve privilege separation, signature checks, replay protection and kernel-enforced grant expiry.
- Account for failure, interruption, concurrency, child processes and cleanup.
- Protect secrets. Report suspected vulnerabilities privately per SECURITY.md.

## Review and testing

- Review the final diff. Update affected docs and guard/SHA256SUMS when covered files change.
- Propose tests after major changes. Run only tests the user explicitly approves. Check CI triggers before pushing and obtain approval for any runs. Wait for lengthy CI only on request.
- Never weaken tests to pass. Flag skipped, simulated or unverified results.
- Require evidence per guard/ACCEPTANCE.md before claiming production readiness.
