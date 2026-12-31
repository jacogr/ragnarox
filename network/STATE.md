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
