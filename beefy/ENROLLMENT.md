<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local BEEFY enrollment

Aggregate verification requires a separately authenticated manifest.
Configure its 32-byte BLAKE2b-256 digest out of band. Never take that
pin from a peer, a validator's metadata or the manifest being checked.
Keep the configured pin independent of the bytes presented for checking.
The linked checks use locally generated public fixtures only.

Use `@beefy.enroll` with the chain configuration, accepted genesis
header hash, the complete active validator view returned for this
finalized import, a configured pin and manifest, and one writable proof
descriptor per roster position. Use disjoint storage. On success each
enrolled slot borrows its complete 112-byte proof from the manifest.
Other slots are empty. Keep the roster and manifest immutable through
use. Any failure invalidates the decision. Earlier successful views do
not authorize another roster, even if they remain in the output buffer.

## RXBE1

This local binary format has no JAM wire compatibility claim. All
integers are unsigned little-endian. All digests use BLAKE2b-256.

| Field | Bytes | Meaning |
| --- | ---: | --- |
| Magic | 5 | ASCII RXBE1 |
| Genesis | 32 | Accepted genesis header hash |
| Roster | 32 | Digest of ASCII RXBR1 followed by every active 144-byte BLS key in position order |
| Count | 2 | Number of enrolled positions from one to the roster size |
| Rows | 258 each | Position (2), exact public key (144), proof of possession (112) |

The pin covers the entire file. Position numbers are zero-based, strictly
increasing and may be sparse. The roster digest includes disabled and
repeated slots. A listed key must occur exactly once across the entire
roster and pass the pinned W3F proof verifier. Any malformed row rejects
the whole manifest, including when that row would be unused. Distinct
enrolled keys can still participate when some other key is repeated.
An omitted position has no aggregate privileges. Individual verification
is independent of the manifest. No threshold or quorum follows from
enrollment.

## Linked verification

From the repository root, build the release library and public
[fixture process](../lib/crypto/bls/README.md) under `build/bls`.
Run `python3 -B verification/beefy/registry.py` to exercise Tiny and
Full manifests with independent Python encoding and both native builds.
