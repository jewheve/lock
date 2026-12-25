# Who can authorize a change

Source review of [jail at 7f22cd0](https://github.com/jewheve/lock/tree/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55). The observations below concern the design and code. No new tests were run.

## Three decisions in the current implementation

| Decision | Evidence | Consequence for a password prompt |
| --- | --- | --- |
| Who can submit a request? | [The launcher](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/jail#L721-L740) can invoke `doas` or `sudo`. An existing root caller goes straight to the helper. | Local authentication controls entry to privileged code. [Goal 2](../ARCHITECTURE.md#network-threat-model) assumes the attacker may already have that privilege. |
| Who can approve one job? | [The worker](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L348-L373) verifies the signature with the grant key named by the active policy. | A password can unlock that key on the trusted signer. The host receives a signature scoped to the request. |
| Who can change or disable persistent protection? | [The policy signer](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/helper#L43-L59) signs the action, host, revision, predecessor, rules, engine digest and grant key. [Boot verification](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/runtime.py#L157-L195) checks the recorded package. | A password entered during setup provides no evidence by itself about which package should load at the next boot. |

Installation copies files. A live check verifies existing state. Neither requires signing a new grant. [Removal](https://github.com/jewheve/lock/blob/7f22cd08efaa77ce69d7b87060999a1c8a9f4057b1ca734077eeb22ea8193f55/network/deploy.py#L107-L145) checks for inactivity. For an active installation the earlier signed disable revision is the security decision.

## Evidence from other projects

- [firewalld's desktop policy](https://github.com/firewalld/firewalld/blob/84d3eec94d43178f95c087c197c09a50b23204ef/config/org.fedoraproject.FirewallD1.desktop.policy.in#L31-L40) uses `auth_admin_keep` for configuration. In [polkit's implementation](https://github.com/polkit-org/polkit/blob/d19a62d5f94add1beb325fe29e5fba4fb5e9f126/src/polkitbackend/polkitbackendinteractiveauthority.c#L1297-L1302), root receives authorization unless the caller requests an explicit policy check. Even that check relies on the local authority and its configuration remaining trustworthy.
- [Qubes Split GPG](https://doc.qubes-os.org/en/latest/user/security-in-qubes/split-gpg.html) puts private operations in a separate trust domain. [NIST SP 800-63B, sections 3.1.1 and 3.2.10](https://pages.nist.gov/800-63-4/sp800-63b.html) distinguishes a password sent to a verifier from a secret that activates a local authenticator. For jail the useful location for the latter is the owner's trusted environment.
- [Tailnet Lock](https://tailscale.com/kb/1226/tailnet-lock) uses separate, long, generated disablement secrets. Its protection against a compromised coordination server illustrates why recovery deserves its own authority. A reusable login password on a potentially compromised host has different properties.

## Limit of the evidence

An independent signing key helps only while the verifier, enrolled public key, boot chain, service manager and owner socket remain protected. [The recorded guest experiment](../network/VALIDATION.md#installed-network-service-on-debian-13) used temporary keys inside the guest. It did not demonstrate signer isolation. [Release gates G and H](../network/ACCEPTANCE.md) remain relevant even with perfect signatures.
