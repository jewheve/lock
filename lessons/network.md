# Network guard

## Check the signed bytes before calling an edit cosmetic

The [fixed engine upgrade guide](../guard/README.md#upgrading-the-fixed-engine) explains why even a comment in `guard/engine.nft` changes the digest bound to a signed policy.

Flag the need for a new signed revision before editing the engine. Updating `guard/SHA256SUMS` records file changes but cannot authorize a policy upgrade.

## Distinguish expiry from a stopped observer

In the [recorded TCP expiry experiment](../guard/VALIDATION.md#independent-capture-of-tcp-data-at-expiry), the receiver saw data during the grant and no further data on that connection after expiry. Replies on two other connections confirmed that observation continued.

When proposing a similar check, include an independent signal that the observer stayed healthy. Keep conclusions scoped to the tested configuration and the [remaining release gates](../guard/VALIDATION.md#remaining-release-gates).
