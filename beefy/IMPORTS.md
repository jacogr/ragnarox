<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Reading newly finalized BEEFY inputs

Call `@beefy.next` in `rx-beefy:imports` with the immutable accepted
chain, current durable heads, verified authority history, change flags
and the exact last processed target. Use the accepted genesis target
initially. Treat this cursor as trusted local progress. Persist it only
after finishing that block's work.

| Result | Meaning |
| --- | --- |
| None | Refused. Discard output and any borrowed views. Keep the prior cursor. |
| False | Caught up at the supplied heads revision. |
| True | Consume the returned posterior, then continue from its target. |

Each call [replays the journal and checks ancestry](../finality/APPLY.md#consuming-finalized-imports).
It takes the first index following the cursor, so a jump across several
blocks produces one result per call in forward order. It reads a SQLite
snapshot by header hash and posterior root, compares the full header,
[decodes the posterior](README.md) and checks the heads and revision
again. Refresh after any intervening write. A returned result describes
the supplied revision. A later signing or publication decision must
recheck its own authorization.

Keep heads, journal buffers, index slots, snapshot bytes, link buffer,
state descriptors and posterior output disjoint. Allow slots for the
entire remaining path. Snapshot depth is zero, so no ancestor header
slots are required. The two map computations may use the same scratch
sequentially. The result borrows the chain, snapshot bytes and validator
descriptors until the next use of their buffers. Copy or consume them
before reuse.

Run `make storage-sqlite` and
`XLLC="$PWD/build/xllc" python3 -B verification/finality/live.py`.
The signed GRANDPA fixture uses a structural Tiny fork with synthetic
history and BLS fields. Two finalized blocks share a superpeak but have
different targets and active keys. The fixture checks each 41-byte
message and all six 144-byte fields, including across restart. It
exercises input selection only. Signing and key validation are separate.
