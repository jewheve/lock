# Roadmap

The features below are proposals. The [sandbox guide](README.md#try-the-sandbox) and [guard guide](guard/README.md) describe what works today.

Support for graphical applications in `sandbox` will remain **Wayland only**. X11 support is outside the scope of `lock`.

## Isolated Wayland sessions

Keep display access off by default. Today, [`-w` / `--wayland`](README.md#try-the-sandbox) shares the selected Wayland socket with the application. The planned isolated mode will create a private display for each job.

Run each component in a separate `sandbox` with its own mount and PID namespaces and seccomp policy. Keep the four commands independently runnable. A trusted supervisor should start them as one job and pass only the descriptors each needs. Use standard Wayland and RFB over local Unix sockets.

| Component | Access required |
| --- | --- |
| Application | A restricted Wayland connection to the job's compositor. Deny screen capture and virtual input control. |
| Headless Sway | A private display with XWayland disabled. Keep its IPC socket inside its sandbox. |
| WayVNC | A preconnected Wayland descriptor for capture and input, plus a local Unix socket for one viewer. Keep its control socket private and block `connect()` after setup. |
| Viewer such as `gvncviewer` | The job's RFB connection. Only the viewer may connect to the host Wayland session. |

RFB can carry clipboard text in both directions. Before enabling this mode, enforce a channel limited to display and input, and prevent the viewer from reading the host clipboard even when focused. If a required restriction is unavailable, refuse the launch. Never fall back to the host display.

**Acceptance tests** should verify rendering and focused input across two concurrent jobs. Confirm that clipboard and file transfers fail in both directions and that Sway and WayVNC cannot reach each other's control sockets. Stop each component and the supervisor in turn. Verify that the whole job exits, its sockets disappear and the other job keeps running.

## Reducing host exposure

Apply the [sandbox design principles](ARCHITECTURE.md#sandbox-design-principles) to the files the launcher reads from the host and the resources it exposes to the job.

- Further reduce the generated `/etc`. Test which programs need account and name lookup files. Explore limiting the font configuration exposed to GUI jobs. Keep certificate verification enabled whenever TLS is used.
- Narrow `/usr` by inspecting dependencies before execution. Test the launcher and application together, including helpers, plugins and libraries loaded after startup. Check that unrelated binaries, distribution metadata and font inventories stay hidden.
- Keep `/sys` hidden and review which entries in `/proc` a GUI job actually needs. Test both ordinary file access and descriptors received from the desktop.
- Keep [selected file inputs](README.md#share-selected-files) independent of storage across launches. Offer separate, opt-in storage per application with a default limit of 1 GiB, adjustable by the caller. Verify that concurrent launches share the limit and that ordinary launches still discard private data when the job and its children exit.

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

Keep [network mode](ARCHITECTURE.md#loopback-policy), GUI access, file selection, persistence and [device access](#hardware-acceleration) independent of the isolation level. In every profile, keep networking offline by default, hide the caller's home directory, refuse root and check confinement before starting the application. A new job that needs a [signed network grant](ARCHITECTURE.md#how-a-grant-works) must obtain its own approval.

**Acceptance tests** should cover a failed launch with no automatic fallback, a manual retry with no surviving children, and a return to Strict on the next ordinary launch. Test the shared protections and each documented exception in all three profiles.

## Optional JSON launch profiles

Let users write and reuse a JSON file for a common launch. A launch profile can select an isolation level and request individual options. Keep the command line usable on its own. Load a file only when the caller explicitly selects it.

This example requests GUI access with networking disabled and no hardware devices selected. The launcher does not accept JSON profiles today.

```json
{
  "version": 1,
  "isolation": "strict",
  "network": "offline",
  "gui": true,
  "devices": []
}
```

Treat the file as data. Reject unknown versions, unknown fields, duplicate keys, invalid values and conflicting command-line options. Apply the same defaults and checks as a manual launch. Show the effective permissions before launch and use the exact settings reviewed. A profile cannot supply a signed network grant or silently authorize a device.

**Acceptance tests** should compare equivalent JSON and command-line launches, reject ambiguous input before execution and verify that a later launch without a profile inherits nothing.

## Hardware acceleration

Support GPU rendering and compute, along with hardware-accelerated video encoding and decoding. **Game support is outside the scope of `lock`.**

Keep hardware devices outside the sandbox by default, including in GUI mode. Require the caller to explicitly select each device for the job.

Show which device nodes, driver interfaces and supporting files the job would gain. Prefer a [render node](https://docs.kernel.org/gpu/drm-uapi.html#render-nodes) for the selected GPU where supported. Some [compute runtimes](https://rocm.docs.amd.com/en/latest/install/docker-containers.html) also require a shared device node. Never expose all of `/dev` or `/dev/dri` to satisfy one request.

Rendering, video and compute can share a driver interface. Describe the operations the driver actually permits. If the requested boundary cannot be enforced, refuse the request and explain the limitation.

**Acceptance tests** should verify default denial, explicit access to one selected GPU, denial for unrelated devices and a clean return to the default on the next launch. Cover GPU access without a GUI, hardware video encoding and decoding, a missing device and a driver that cannot enforce the requested scope. Include descriptors passed by the Wayland peer in the GUI review.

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
