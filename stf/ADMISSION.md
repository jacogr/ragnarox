<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Block envelope and extrinsic commitment

Use `@admission.check(config, wire, parent, prior, previous, ceiling, slots, scratch)`
from `<rx-stf:admission>` before applying the block. The caller supplies
an immutable complete block, the accepted parent header hash, the
independently computed prior state root, the parent slot and an inclusive
current slot ceiling. The slot must be strictly greater than its parent.

On success `%Admitted` contains the decoded block and exact original
signed and unsigned header views. The unsigned prefix excludes the
96-byte seal. Keep the original bytes and the caller-owned `%BlockSlots`
live and unchanged. Verify the seal, VRF proofs, ancestry, markers and
chapter rules separately before publishing state.

The [Gray Paper header commitment](../vendor/graypaper/text/header.tex)
hashes five BLAKE2b-256 digests in wire order. Tickets, assurances and
the three dispute sequences together use their exact encoded spans.
The counted preimage sequence keeps the four-byte service identifier
and replaces each blob with its raw data digest. The counted guarantee
sequence replaces each original report with its digest, retaining the
slot and counted credentials. No length prefix is added to the final
160-byte concatenation.

Keep all slots and scratch mutually disjoint and separate from the
original bytes and retained state. Scratch may be reused on return.
With P preimages and G guarantees, the larger of 9 + 36P and 9 + 235G
bytes suffices. Actual counts use canonical natural prefixes, so a block
without either needs one byte. A missing result indicates an invalid
envelope, malformed input, commitment mismatch or insufficient workspace.
Discard all partial slots on failure. No caller state is committed.

See the [independent commitments and tampering cases](../tests/stf/admission.xlls).

## Before sealing

Call `@admission.commit(config, body, slots, scratch, digest)` with the
exact five encoded components, starting at the ticket count and ending
after disputes. The function consumes the whole body and writes the
32-byte header commitment. The returned extrinsic borrows the body and
slots. Keep all four buffers disjoint and discard outputs on failure.
Signed admission uses this same operation on the suffix after the header.
Semantic checks and signed import are still required.
