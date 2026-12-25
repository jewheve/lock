# Workflow

## Keep review criteria independent of the proposed change

[systemd](https://github.com/systemd/systemd/blob/main/AGENTS.md#L32-L33) uses guidance from the trusted base revision during review. If a contribution edits both the guard and its acceptance criteria, evaluate the guard against the original criteria and explain any proposed changes to them separately.

## Check the complete file list before pushing

The [regression workflow](../.github/workflows/regression.yml) skips Markdown-only pushes. Updating `guard/README.md` also changes its entry in [SHA256SUMS](../guard/SHA256SUMS), which falls outside that exclusion. The [guard labs](../.github/workflows/guard-test-2.yml) have separate filters.

Review the current triggers against all files being pushed, including generated files. If CI would run, obtain approval for those runs before pushing.
