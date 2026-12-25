# Project instructions

## Scope

- Use English for all project changes, including code, comments, messages, documentation and commit messages.
- Target Linux and Wayland only. Prioritize security over convenience, compatibility and performance.
- Stay within the requested scope. Read only the relevant code and documentation. Treat ROADMAP.md items as proposals until requested.

## Choosing a solution

- Start with the simplest clean design that meets the requirements. Avoid unnecessary dependencies and complexity.
- Challenge your preferred approach. Look for a simpler or safer alternative and compare both against the same requirements. Repeat until no meaningful improvement remains.
- You may use multiple agents to critique alternatives independently.
- Before a large change or a workaround, explain the trade-offs, the alternatives considered and why a smaller or cleaner solution falls short. Wait for the owner's explicit approval.
- Never dismiss an alternative solely because it takes more work. Support claims that no viable alternative exists with concrete technical evidence.
- If you spot a worthwhile cleanup of the code or project structure, propose it separately to the owner. Explain the benefit and wait for explicit approval before implementing it.

## Security

- Follow [Goal 2](ARCHITECTURE.md#network-threat-model) for the network guard. Block unapproved traffic and unauthorized direct firewall changes, including by host root. Goal 1 remains a research topic.
- Deny access by default, grant only necessary privileges and fail closed if required protections cannot be enforced.
- Preserve privilege separation, signature verification, replay protection and kernel-enforced grant expiry.
- Get explicit owner approval before weakening isolation or expanding permissions. Consider failures, interruption, concurrency, child processes and cleanup.
- Protect secrets and follow SECURITY.md for private reporting of suspected vulnerabilities.

## Testing and review

- Review the diff for small edits and work in progress. Run tests only if explicitly requested.
- After a major change, propose relevant tests and wait for explicit user approval. A request to run specific tests authorizes those tests only.
- Check workflow triggers before pushing. Obtain approval before triggering CI, including through a push. Do not wait for lengthy CI runs unless requested.
- Never weaken tests to make them pass. Report skipped, simulated and unverified results accurately.
- Update affected documentation and guard/SHA256SUMS when covered files change. Review the final diff.
- Follow guard/ACCEPTANCE.md before claiming production readiness.
- Change these instructions only with explicit owner approval.
