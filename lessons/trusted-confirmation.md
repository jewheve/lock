# Trusted review and request transfer

Source review of [jail at 7f22cd0](https://github.com/jewheve/lock/tree/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55). This review evaluated possible shortcuts against the current signer. It did not test a new user interface, device or transport.

## The screen is part of the decision

[The job signer](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/helper#L62-L74) compares the host and policy against independently supplied values. It presents the parsed job on the controlling terminal, asks for confirmation and signs the same data. [The setup guide](../network/README.md#6-grant-temporary-access-to-one-job) distinguishes the active policy from a staged successor. Accepting a host-supplied policy digest as its own reference would remove that independent comparison.

| Evidence | Consequence for jail |
| --- | --- |
| [OpenSSH's agent design](https://www.openssh.com/agent-restrict.html) explains why a generic confirmation or hardware touch can be misleading without destination context. [Android Protected Confirmation](https://developer.android.com/privacy-and-security/security-android-protected-confirmation) distinguishes visible text from signed, undisplayed data. | Show the account, command, destination, protocol and duration on the trusted side. A signed field alone cannot prove a person saw it. |
| [BIP 388](https://bips.dev/388/) describes registering a named policy on a trusted signer. [Reviewers](https://github.com/bitcoin/bips/pull/1389#discussion_r1592549251) discussed the tension between small screens and full inspection. | A locally chosen name can summarize previously checked details. A name supplied by the requesting host has no such meaning. |
| [OpenSnitch](https://github.com/evilsocket/opensnitch/issues/413#issuecomment-1730521162) discussed showing why an application prompted again. [Qubes developers](https://github.com/QubesOS/qubes-issues/issues/6347#issuecomment-768023399) discussed focus and repeated confirmations. | Highlight changed values. A newly arriving job must never take the place of a request already under review. |
| [KeePassXC maintainers](https://github.com/keepassxreboot/keepassxc/issues/4374#issuecomment-1025216969) debated unsupported confirmation settings. | A missing signer or unsupported confirmation method needs an explicit error. A local password fallback would change who can authorize traffic. |

## Constraints found in the current format

- [Key parsing](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/policy.py#L73-L105) accepts plain `ssh-ed25519`. [OpenSSH](https://man.openbsd.org/ssh-keygen.1) represents security keys with distinct types such as `sk-ssh-ed25519@openssh.com`. A hardware PIN would need separate integration and verification work.
- [The encoded job](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/policy.py#L183-L191) can be 3,000 bytes. [Terminal transfer](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L634-L647) uses [Base64](https://www.rfc-editor.org/rfc/rfc4648#section-4), giving up to 4,000 characters. [DENSO WAVE's capacity table](https://www.qrcode.com/en/about/versionPage/versionPage31_40.html) gives 2,953 bytes for version 40 at level L in byte mode. Even raw, uncompressed jobs can exceed one QR symbol.
- The request includes arguments and the working directory. Automatic transfer would move host-controlled data across the trust boundary. Treat transport confidentiality, request size and the destination of that data as separate review questions. A short pairing code alone cannot replace the full signed request.
