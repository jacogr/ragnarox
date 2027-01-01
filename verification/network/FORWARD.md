<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline CE 128 forward verification

The [current driver](../../node/driver.xlls) discards a reverse walk
that fills all 64 entries without reaching a known parent. It has no
automatic forward continuation. This experiment asks whether a receiver
can recognize a different, internally consistent branch before handing
any block from that page to a signed importer.

## Reproduce the unsigned checks

Run from the repository root after setup.

```sh
build/xllc test verification/network/forward_test.xlls -O0
build/xllc test verification/network/forward_test.xlls -O3
```

The [test](forward_test.xlls) uses the native [request and block
codecs](../../network/blocks.xlls), the normal [reverse
walk](../../network/catchup.xlls) and a synthetic sender with enough
unsigned Tiny wires for both examples. Only the sender reads that
history. The receiver starts with a target hash and a local genesis hash.
The extra checkpoint logic lives entirely in the test. The sender's
arrays do not change the node's history capacity.

| Gap | Reverse pages before exhaustion | Additional descending pages | Result |
| --- | --- | --- | --- |
| 99 | 3, 16, 16, 16, 13 | 16, 16, 3 | Eight linked windows. Forward replay ends with three blocks and reaches the target. |
| 113 | 3, 16, 16, 16, 13 | 16, 16, 16 | Eight checkpoints used. One block remains unknown. No forward request is issued. |

The short first reply forces an irregular walk. The 99-block test also
limits the extra requests to two in a separate attempt. Three blocks
remain missing even though one checkpoint is free. A malformed reply
spends its attempt without creating a checkpoint.

## What binds a reply to the target

1. Start a descending inclusive request at the requested header hash.
   The decoder hashes each sealed header and checks the parent link
   to the next header. Save the starting hash and count of each
   validated page before reusing its buffer. The oldest header supplies
   the exact hash to request next.
2. On this fixture the first 64 wires fit in staging. The normal walk
   refuses the last page because its parent remains unknown. The test
   keeps independently verified hashes. It never imports from the
   failed trail. Continue descending from the missing hash until the
   oldest parent equals the local anchor. Neither a slot number nor an
   advertised best head proves this link.
3. Only after reaching the anchor, request ascending exclusive pages
   in reverse checkpoint order. The decoder checks the first parent
   and every internal link. Require the exact checkpoint count and
   hash the last sealed header. Its digest must equal the recorded
   endpoint before any part of that window is available for further
   validation. The last endpoint must be the original target.

An alternate sender shares blocks 1–3 and diverges at 4. Its next
16 blocks pass the ordinary ascending parser. The endpoint comparison
rejects the whole window. The original sender can then satisfy the
same query. A missing target, empty reply or short final prefix cannot
complete the walk. A short reply can be legal on the wire. This verifier
fails closed instead of accumulating partial windows.

These hashes constrain header ancestry. They do not authenticate the
source, validate extrinsics or grant finality. The test advances a
structural cursor only. A node would still need to validate signatures,
execute the STF and commit each block durably before advancing its
accepted cursor.

## Separate private signed replay

The earlier 65-block experiment requires the staged Tiny history profile
with 67 entries, an owner-matched closed slot-61 archive and genesis
configuration, and the original signed slot 62–75 extension. Those
inputs and the scratch harness are outside this checkout's tracked
files. The commands above require none of them.

To repeat that experiment on disposable copies with those inputs, run
both optimization levels with the same history profile and no signing
calls. Keep the donor and each receiver in separate stores.

1. Restore the donor, admit the signed extension via `@branch.receive`,
   close and reopen. Check best 75 and finalized 61. Obtain the actual
   request-bound pages via `@node.path` and `@blocks.reply`.
2. From genesis, request 16 descending blocks starting at 75, 59, 43
   and 27. Check 64 staged wires and 22,150 bytes. Refuse continuation
   on malformed input. In the exact depth case the missing parent is
   block 11. Its hash is committed by block 12. Verify that block 11
   names local genesis before importing it. With block 11 already
   accepted, the same reverse pages can complete without a bridge.
3. The scratch harness retained the reverse transcript and compared
   every forward header with the resulting hash sequence. Request
   ascending pages from genesis, 26, 42, 58 and 74. Check all 65 signed
   imports in parent order. Compare the stored blocks and posterior
   states with the donor and the entire receiver store with its reopen.
4. Interrupt a separate receiver after 31 imports, inside the second
   page. Reopen at 41, revalidate the transcript and resume from 41,
   57 and 73 under a fresh simulated generation. Require the same rows
   as the uninterrupted receiver, best 75 and finality still at genesis.
   Reject a competing signed child of 41, stale requests or generation,
   changed anchor, repeated or malformed page and missing target.

That scratch run modeled queueing and connection generations without
sockets. It allowed six forward requests including those before the
interruption. It did not implement persistent scheduling or exercise
the additional descending windows above. A live implementation would
need explicit depth, byte and malformed failure reasons, bounded work
across retries and restarts, fresh peer and finality checks, durable
cursor recovery and available history capacity. No continued peer
service or live recovery result follows from these tests.
