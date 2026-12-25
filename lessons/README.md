# Project experience

Record only verified experience from work on this project. Skip example entries and general advice. Link each entry below with its source and relevance to the project. Keep secrets and private security findings out of this directory.

## Index

- [Rewind sealed snapshots before handing them to Bubblewrap](snapshot-handoff.md). The launcher's input descriptor offset determines which bytes reach the sandbox.
- [Track descendants before cancelling the launcher](cancellation.md). Process IDs can be reused and surviving children can be reparented.

### Network approvals

| Question | Project lesson | External evidence |
| --- | --- | --- |
| Can a password replace the owner's signature under Goal 2? | [Who can authorize a change](network-authority.md) | [polkit](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html), [Qubes Split GPG](https://doc.qubes-os.org/en/latest/user/security-in-qubes/split-gpg.html) |
| What would an approval on the same machine have to protect? | [Approval on one Linux host](single-host-approval.md) | [polkit review](https://github.com/polkit-org/polkit/pull/452), [systemd](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html), [Kicksecure](https://www.kicksecure.com/wiki/Dev/user-sysmaint-split) |
| What can a signer remember between launches? | [Repeated job approvals](job-approval-scope.md) | [Qubes discussion](https://github.com/QubesOS/qubes-issues/issues/4898), [OpenSnitch discussion](https://github.com/evilsocket/opensnitch/issues/413) |
| What has the operator actually confirmed? | [Trusted review and request transfer](trusted-confirmation.md) | [OpenSSH design](https://www.openssh.com/agent-restrict.html), [signer design review](https://github.com/bitcoin/bips/pull/1389#discussion_r1592549251) |
