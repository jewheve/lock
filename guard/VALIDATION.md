# Validation record

20 December 2026. Experimental review build. **Deployment on sensitive systems remains blocked.** The [release gates](ACCEPTANCE.md) list the evidence required for approval. These results apply only to this build.

| Check | Result | Evidence and limits |
| --- | --- | --- |
| Linux UAPI constants | Passed | The C compiler checked the assertions against the installed Linux headers. This check makes no calls to the running kernel's Netfilter interface. |
| Guard tests | 43 of 43 passed | Python 3.13.5 and OpenSSH 10.0p2. Tests used temporary keys and covered rejected changes, revisions, interrupted writes, replay prevention, message formats, ownership errors, readback, unit file contracts and installation under a temporary root. |
| Existing network tests | 25 of 25 passed | The baseline `test_network.py` exercises the legacy executable. It provides no coverage of the standalone guard. |
| Staged installation | Passed | File and directory permissions and the command list were checked without activating any unit. |
| Kernel and table ownership | Incomplete | `tests/netns_lab.py` returned 77. The environment lacked `nft` and denied access to a Netfilter socket. The live nft compiler has yet to check the rules. |
| Live systemd units | Incomplete | The local systemd-analyze 257 required `/tmp`, which was absent. Verification did not complete and PID 1 never started the units. |
| TCP and UDP across two namespaces | Incomplete | `tests/traffic_lab.py` returned 77 because networking tools were unavailable. This test requires a transient lab unit under `system.slice`. |
| SSH, FORWARD and privilege boundaries | Untested | Simulations cannot establish SSH continuity, protection against root, expiry during a live connection or compatibility with a VM manager. |

## Evidence to collect in the next trial

1. Prepare an independent recovery console and a test snapshot. Isolate the link externally. Record the kernel, nft and systemd versions, security policy and initial ruleset.
2. Pass `make test` and the private namespace test before installing system files. After installation, verify the units and check for independent paths that could bring networking up.
3. Sign a test policy with the owner's chosen forwarding chain. Record the revision, policy and compiled digests, port ID and table handle. Check that `forward_in_table` agrees with the actual presence of a forwarding chain.
4. Use an independently monitored lab network. Test existing and new inbound SSH connections and both permitted and denied forwarding paths. Compare the original input rules with the live rules. Keep a separate recovery channel throughout.
5. Grant access to an ordinary job. Test a second job under the same account and a different port. Hold a connection open through expiry and observe the last outbound packet from an independent peer. Repeat with UDP. Distinguish application failure from a firewall decision.
6. Test a separate administrative socket against a control table in the isolated namespace. On a dedicated test machine, verify that ownership survives worker exit, idle periods and service manager re-execution. Confirm that new requests fail after the last ownership reference closes. Never flush the host ruleset.
7. Test an incorrect revision, the wrong key, a missing file and an interrupted boot. Observe the network externally for leaks. Rehearse recovery and signed disablement before considering deployment.
8. Verify that system policy restricts untrusted processes from managing units, accessing the descriptor, replacing verification keys or executables, or changing cgroup membership. Record separate results for each distribution.

The build remains experimental while any applicable gate is open.
