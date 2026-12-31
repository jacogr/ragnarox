<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Validator message bodies

Use the [JAMNP-S v1 profile](https://github.com/jacogr/ragnarox/issues/473#issuecomment-8244165950)
with the pinned Gray Paper v0.8.1. These xllc entry points consume and
produce complete message bodies. The stream owner checks the negotiated
profile, direction, peer role, stream kind, message order, size and
termination. It owns the single length prefix. Discard provisional
results on reset, incomplete input or unexpected messages. Keep caller
scratch disjoint from immutable inputs and discard scratch on failure.

## CE 141 assurance distribution

[CE 141](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L678-L698)
carries a 32-byte parent, one bit per configured core in increasing
order with zero high padding, and a 64-byte Ed25519 signature. Use
`@ce141.size(cfg)` to require exactly 97 bytes on Tiny or 139 on Full
before accepting a body. There is no validator position or count on
the wire. The assurer sends one message and finishes. The receiving
validator finishes without a reply.

1. Supply an [assurance head](../assurance/README.md) from the accepted
   local parent. Use its prior keys and assignments surviving judgments
   even when the new author set differs. Route to possible posterior
   authors about two seconds before the slot. At an epoch boundary their
   routing switches one slot before the assurer set switches.
2. After durable release, call `@ce141.write(head, local, item, dst)`
   with the local authenticated Ed25519 identity. Keep the returned
   prefix of the caller buffer stable until consumed. Publication still
   requires the normal custody and signer checks.
3. Call `@ce141.read(head, peer, body)` with the authenticated remote
   Ed25519 identity. Retain the immutable body while using the result.
   Both operations require a unique match in the prior roster and use
   the same admission checks as `@assurance.collect`. A forwarder cannot
   supply an alternative signer position. Collect accepted statements
   together to reject duplicates and recheck at block admission.

[Body tests](../tests/network/assurance.xlls) use independently encoded
public fixtures from `verification/validator/edkeys.py`. For each profile
sign with `ed25519(1, message, first=V-1)`. The message is ASCII
`jam_available` followed by Python hashlib BLAKE2b-256 over a zero
parent and the fixed-width little-endian bitmap with only bit C-1 set.
