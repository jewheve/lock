# Isolation

## Review what a shared socket lets the application do

[Bubblewrap](https://github.com/containers/bubblewrap/blob/main/README.md#sandbox-security) leaves the sandbox policy to its caller. A read-only mount can still expose a service through a socket.

For a change to `jail -w`, review which peer the application can contact and which file descriptors that peer can pass. The [current launcher](../jail) shares a host Wayland socket. The [private display design](../ROADMAP.md#isolated-wayland-sessions) remains a proposal.

## Keep a new permission with the workload that needs it

[Firecracker added a dedicated seccomp filter for a block worker](https://github.com/firecracker-microvm/firecracker/pull/6131). Firecracker separates filters by thread. Here, the relevant distinction is the launch mode.

If a GUI application needs a syscall, compare its requirements with offline CLI jobs before changing the shared allowlist. Propose coverage for both the intended use and continued denial in unaffected modes.
