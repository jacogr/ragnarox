<!--
Copyright (c) 2026, 2027 ragnarox contributors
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

## Bounded parent recovery

Use a zeroed [Trail](catchup.xlls) and disjoint caller-owned byte storage
for a missing sealed header ID. Keep one walk per node in the local
fixture. The hint supplies a lookup key only. It never advances finality.

1. Call `@trail.begin` with the selected accepted chain and the unknown
   target. `@trail.query` returns the next descending query, borrowing
   the exact missing hash. Copy it with `@network.session.fetch`. Match the
   responding peer and the echoed request to the current walk.
2. On a complete response call `@trail.page` with disjoint decode slots
   and the same staging span each time. It checks the whole page, copies
   each needed wire and stops at a known viable parent. After success
   release the event with Accept. An incomplete walk exposes no wires.
   Ask again only when the previous exchange has retired. The limits are
   16 blocks per page, 64 retained ancestors and the caller's byte cap.
3. When `ready` becomes true, `@trail.block` returns a borrowed wire in
   parent-first order. Check the current parent and finalized branch,
   verify signatures and execute the STF. Only after durable acceptance
   call `@trail.committed` against the updated chain. The last commit
   clears `active`. Any publication uses the committed history.
4. On timeout, failed validation, loss of a viable parent or cancellation,
   zero the trail and discard the staging bytes. Keep all previously
   committed state. Never reuse a retained wire after its storage changes.

The current driver can stage exactly 64 missing blocks if the last
one names a known parent on or above the local finalized branch and
the wires fit in 256 KiB total. With 65 missing blocks it discards
the unanchored walk. The driver has no automatic ascending continuation.
The per-reply 256 KiB limit applies separately to each message.

Run the [unsigned traversal checks](../verification/network/traversal_test.xlls)
offline. They queue a request on a simulated lane, frame a reply and parse
linked Tiny blocks across full and short pages. They check when a wire
becomes available for validation. They do not execute signed imports,
increase the archive capacity or establish live recovery.

```sh
build/xllc test verification/network/traversal_test.xlls -O0
build/xllc test verification/network/traversal_test.xlls -O3
```

## Live Tiny exchanges

A session permits one outstanding fetch and one inbound request per
authenticated peer, including peers outside the announcement grid.
The request and its response each need one frame and clean FIN. A fetch
retains its 37-byte query for comparison. The receiver checks the page
structure and requested ancestry before delivering a response token.
A response is limited to 256 KiB. Larger blocks need a different local
resource policy and cannot be imported by this fixture.

Call `@network.session.reply` with an accepted chain, selected tip and
complete wires indexed by that same chain. It copies the result before
returning. Reject unknown or unavailable requests. Defer retains a
token without extending its five-second deadline. A subsequent stream
can wait in the existing candidate slot while transport delivery of
the previous reply is acknowledged. Other links keep their own turns.
Disconnects invalidate outstanding tokens. Retry only after checking
the selected peer and `@network.session.pending` again.

The [loopback exercise](../verification/network/up.py) checks simultaneous
requests, consecutive pages, canceled and expired exchanges, unrelated
parents and progress on another link. Its synthetic wires exercise framing
and ancestry only. They are never published as signed blocks.
