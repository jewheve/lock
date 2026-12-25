# Project lessons

Read the entry that matches the decision you face.

| When working on | Read |
| --- | --- |
| Sandbox permissions, Wayland, file descriptors or seccomp | [Isolation](isolation.md) |
| Signed policy upgrades or evidence of grant expiry | [Network guard](network.md) |
| Agent guidance, review criteria or CI triggers | [Workflow](workflow.md) |

## Adding a lesson

Save a lesson when a verified result corrects an assumption or a practice from another project changes how we would approach a recurring decision. Skip routine work, speculation and session logs.

1. Update the closest entry. Add a topic and index row only when needed.
2. Use a decision as the heading. Link the observation to a specific source, such as a merged change, official documentation or a recorded local result.
3. Explain how it applies here and where the comparison ends. Distinguish a proposal from behavior verified in this project.
4. Replace obsolete advice when evidence changes. Keep secrets and unpublished security findings out of this public directory.

This approach draws on [Compound Engineering's learning workflow](https://github.com/EveryInc/compound-engineering-plugin/blob/main/AGENTS.md#L43) and [containerd's task-specific reading guide](https://github.com/containerd/containerd/pull/13980).
