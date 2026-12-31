<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# CE 129 state ranges

[JAMNP-S v1](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#ce-129-state-request)
requests a block's posterior by header hash. Resolve that hash and the
expected posterior root together from authenticated local history. A
header's parent state root belongs to its parent. A response never supplies
its own trust anchor.

## Coverage

A request contains a 32-byte header hash, two inclusive 31-byte bounds
and a little-endian u32 maximum. Read exactly two response frames and a
clean FIN. The first body concatenates raw 64-byte GP nodes. The second
concatenates keys and GP length-prefixed values, including present empty
values. Neither body has an outer count.

Use `@ce129.verify` with the original query and accepted target. It parses
the pairs into disjoint caller scratch and borrows values from the second
body. Discard scratch on failure. A successful nonempty page proves every
key from the requested start through the final returned key. Continue at
that key's big-endian successor if it is below the requested end. Never
infer absence in an unproved suffix or import a page as a whole state.

The verifier follows both boundary paths from the supplied root. It
requires each parent before its children, permits the two paths to
interleave, and rejects unused nodes. It reconstructs subtrees strictly
between the boundaries from the ordered rows at their original depths.
The left edge of a branch stores 255 identity bits. Right edges and the
root retain all 256. The trusted root must describe a canonical GP trie.

## Local interpretation

The profile leaves the zero-pair end path unspecified. With no last key
we accept only the start path, with no nodes for an empty root. The path
must prove the entire inclusive interval empty. A divergent leaf in the
interval or an unresolved nonempty sibling intersecting the interval
prevents that conclusion. Retry a narrower interval when the proof is
insufficient. Never invent an end key.

Count both four-byte message lengths plus both bodies toward the request
maximum. A page with exactly one actual pair can exceed that maximum
with its complete proof. Zero pairs have no exception. The receiver
still enforces independent hard limits on frames, bytes and row slots
before accepting data. A proof contains at most 497 nodes because two
paths of 248 branches and a leaf share the root.

## Serving a pinned view

`@ce129.serve` uses the ordered [storage view](../storage/view.xlls)
and its [boundary paths](../storage/path.xlls). Keep the view and all
backing rows and values pinned until the function returns. Supply
disjoint writable node and pair buffers, bounded by local policy.
The returned bodies borrow these output buffers independently of the
view. Discard both buffers on failure and refuse or reset the stream.

The producer scans the requested range in order. It tries the longest
prefix fitting the body and start path, then at most one conservative
fallback that reserves room for the second path. The first matching
pair always gets a complete proof attempt. A later key can have a
shorter proof, so this bounded strategy can return fewer pairs than an
exhaustive search. A local cap too small for the first pair and proof
causes refusal. It never converts an oversized match into an empty page.

## Public loopback exchange

Follow the [loopback setup](LOOPBACK.md) for the adapter, identities
and pinned W3F inputs. From the repository root run

```sh
python3 -B verification/network/statepage.py "$RX_ADAPTER" "$RX_IDENTITIES" --vectors build/conformance
```

At both optimization levels, two peers exchange CE 129 over one
authenticated link. The fixture takes the parent hash and posterior
root from the pinned Tiny fallback block 20. Python reconstructs the
root from the pre-state and checks every returned proof node and pair
byte independently. The 24,576-byte limit yields three pages covering
all 21 rows, including one single-pair exception. Each page must fail
verification after a proof mutation. A point gap returns a verified
empty response and an unknown header causes a reset.

The local fixture supplies the trusted target. This checks transport,
pagination and proof verification. It performs no chain selection,
state import or database update.

## Isolated full-state traversal

[statesync.xlls](statesync.xlls) retains the header hash, posterior root
and history revision from an independently trusted local target. Resolve
these together again before each page and before publication. No peer
supplies a trusted root.

* Start a zeroed `%StateSync` with `@statesync.begin`. Keep the same
  private staging allocation for the traversal. Send the exact current
  `query` only while `started` is true and `complete` is false.
* After both response frames and clean FIN, pass the retained request,
  proof and pair bytes to `@statesync.page`. It checks the current
  target and continuation, verifies the proof, copies the canonical
  pairs and advances beyond the last proved key. A proven empty suffix
  or a page through the all-ones key completes coverage. The per-body
  cap is 256 KiB. Total staging is capped at 16 MiB and 65,536 entries,
  subject to smaller caller limits.
* Release page scratch and network buffers after the call. A failed
  page, revision change or interrupted traversal requires discarding
  staging and restarting from a freshly pinned target.
* Only `@statesync.finish` may publish the complete ordered view. It
  checks the target again and recomputes the root over every staged
  entry. Keep the staging bytes and output entries immutable until
  `@view.release`. Neither the partial buffers nor the completed view
  updates the caller's SQLite store, chain selection or finality.

## Live Tiny pages

Use `@network.session.state` with the selected peer and active traversal.
It retains the 98-byte query and its local revision in the outgoing slot
shared with CE 128. Only the query goes on the wire. A revision mismatch
leaves the token available for rejection and the supplied cursor untouched. On
kind 129 the responder calls `@network.session.serve` with a pinned view
matching the requested hash. Release the view after the call. The session
retains separate frames for the witness (up to 497 nodes or 31,808 bytes)
and the pairs (up to 256 KiB), including an empty second frame.

A response token becomes available only after both frames and FIN.
Pass it to `@network.session.apply` with a fresh trusted target, disjoint
row scratch and private staging. It performs the page check above and
consumes the token on success. Generic Accept cannot bypass verification.
Reject a failed response, discard staging and retry from a new target.
On expiry or link loss discard the traversal even if the last page
succeeded. Request a continuation only when the previous slot is idle.

The [six-listener exercise](../verification/network/up.py) discards a
partial traversal, rejects a changed local revision, then starts over and
checks the entire two-row root after a third, empty page. The source and
independently reconstructed target are synthetic. This test makes no
claim about database installation or interoperability with other clients.
