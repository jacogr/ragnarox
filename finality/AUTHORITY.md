<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Authority history

This is a local JAM profile for [GRANDPA](README.md). C(8) supplies the
active validator records in each accepted posterior state. The ordered
Ed25519 public keys, including all disabled positions, define the
electorate. Changes only to unrelated fields leave it intact.

Build an immutable history in accepted parent-first order. For each
entry call `@authority.append` with its exact signed identity and full
posterior map. The function recomputes the state root and decodes C(8)
to exhaustion. Keep separate Ed25519 descriptors and immutable state
bytes alive for each assignment. Unchanged entries reuse their parent's
descriptor slice. Keep accepted chain entries stationary and immutable.
Rebuild after moving those buffers. Reuse the validator descriptors and trie
scratch between calls. Discard the incomplete history on failure.

Set zero starts at trusted genesis. A changed ordered key list advances
the parent's ID by one and starts a new interval. Restoring an earlier
assignment still creates a fresh ID. Competing forks can carry prospective
changes at the same height or ID. Only the finalized branch can activate
one. Never treat a prospective set as authorization to sign or accept
historical proofs from another branch.

Use `@authority.context` for the current finalized prefix. The old set
can finalize the first change block. Advance the finalized anchor and
activate its new set at round one in a single transaction. A later
change on that same branch needs its own justification.

`@authority.digest` commits to the active assignment using BLAKE2b-256
over the following concatenation.

| Field | Bytes |
| --- | ---: |
| ASCII RXGA1 | 5 |
| Signed genesis header hash | 32 |
| Set ID, little-endian | 8 |
| Signed change anchor hash | 32 |
| Posterior root at that anchor | 32 |
| Position count n, little-endian | 2 |
| Ordered Ed25519 keys | 32n |

Allow 111 + 32n scratch bytes. This local commitment binds the durable
signing selector. It does not change the RXGV1 message.

Run `tools/native-xllc test tests/finality/authority.xlls -O0` and
repeat at `-O3`. The pinned Tiny digest uses an independently calculated
single-leaf state root and the exact fields above.
