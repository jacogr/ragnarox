<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Block synchronization bodies

The [JAMNP-S v1](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md)
bodies here use [standard stream framing](STREAMS.md). All peer input
is untrusted. A new hint initiates a possible fetch. Only signed STF
import can admit a retrieved block and only verified finality can move
the anchor.

## UP 0

Each side sends one handshake before announcements. From an immutable
accepted chain snapshot, `@up0.leaves` marks the strict descendants of
the finalized block with no children. Supply one scratch byte per entry
and disjoint output storage. A chain ending at its anchor has no leaves.
Every fork contributes its leaves independently of local preference.
The count uses GP natural encoding. Each hash and LE32 slot pair uses
36 bytes. Bound the total frame before allocation and supply the
maximum leaf count to `@up0.handshake`. Iterate its borrowed entries
with `@up0.hint`.

Use `@up0.write` for newly accepted descendants. The body contains
the complete signed header followed by the finalized hash and slot.
`@up0.read` checks the structure and exact extent. It cannot establish
the truth of either the announcement or the claimed finality.

## CE 128

A request names a header hash, one direction byte and a LE32 maximum.
The maximum is a ceiling. Allocate fixed local page space independently.
The responder must supply an eligible tip from its current local chain
selection and the immutable verified archive from that same snapshot.
The harness conservatively serves only the path ending at that tip.
A caller with a conflicting or unavailable selection rejects the stream.

* Ascending starts with the child on the selected path. An anchor equal
  to the tip can yield an empty sequence.
* Descending includes the named block and proceeds towards genesis.
  Configured genesis is a header and state, with no ordinary block body.
  A direct descending request for it is rejected.

`@blocks.reply` uses caller-owned index scratch and disjoint output.
It checks each selected archive header and returns only complete block
wires within the page. A missing wire or failure to fit the first block
requires reset. Archive integrity and signed validity are prerequisites.
No additional count or block lengths go into the reply.

`@blocks.read` consumes the single complete response body. Provide
reusable block decoder slots and one output view per allowed block.
Discard scratch on failure. Returned views borrow the original body.
The decoder checks the maximum count, exact consumption and linkage
through complete sealed header hashes. Process a descending page in
reverse for import after finding a known parent. Keep the requested
branch separate from the current head until verification succeeds.
