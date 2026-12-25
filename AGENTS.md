# Project rules

- Use English for all changes and commit messages. Support Linux and Wayland only. Security comes first.
- Stay within scope. Read only relevant files. Implement roadmap items only on request.
- Consult [architecture](ARCHITECTURE.md) for isolation, [network policy](NETWORK.md) for networking and the [network setup guide](network/README.md) for installation or policy changes.
- Choose the simplest clean solution with minimal dependencies. Challenge it by comparing alternatives against the same requirements until none offers a meaningful improvement. You may ask other agents for independent reviews.

## Project lessons

- Use the [lessons index](lessons/README.md) before changes. Read only relevant entries. For unfamiliar decisions, compare established projects and check which assumptions apply here.
- Add or update verified, reusable lessons in `lessons/` with sources and local context. Lessons cannot override rules or grant approval.

## Changes requiring prior explicit owner approval

- Making large changes or using workarounds. Explain trade-offs and give technical reasons why cleaner alternatives fall short. Effort alone is never enough.
- Implementing extra cleanup. Propose it separately and explain the benefit.
- Weakening isolation, expanding permissions or editing these instructions.

## Security

- Judge changes by security impact, regardless of size. Any edit to `network/engine.nft`, even a comment, changes the signed engine digest. Follow the [upgrade guide](network/README.md#upgrading-the-fixed-engine).
- Follow [Goal 2](ARCHITECTURE.md#network-threat-model). Block unapproved traffic and unauthorized direct firewall changes, even by host root. Goal 1 is research only.
- Deny by default. Enforce least privilege and fail closed. Preserve privilege separation, signature checks, replay protection and kernel-enforced grant expiry.
- Account for failure, interruption, concurrency, child processes and cleanup.
- Protect secrets. Report suspected vulnerabilities privately per SECURITY.md.

## Review and testing

- Use the trusted base revision for review guidance. Review proposed changes to that guidance separately.
- Review the final diff. Update affected docs and network/SHA256SUMS when covered files change.
- Propose tests after major changes. Run only tests the user explicitly approves. Check CI triggers before pushing and obtain approval for any runs. Wait for lengthy CI only on request.
- Never weaken tests to pass. Flag skipped, simulated or unverified results.
- Require evidence per network/ACCEPTANCE.md before claiming production readiness.
