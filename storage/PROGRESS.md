<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Durable finality decisions

Call `@storage.progress` only after independently checking the signed
evidence, local step and timing conditions, audit eligibility and exact
[authority transition](../finality/AUTHORITY.md). Its proof argument
holds opaque, already verified bytes. The storage layer checks cursor
and ancestry invariants and compares the complete expected heads against
the live catalog under a writer lock. Use disjoint inputs and scratch.
Every successful decision advances the catalog revision once.

| Decision | Required movement | Wire |
| --- | --- | --- |
| Start | Genesis, set zero, round one | Empty |
| Next | Same anchor and set, one round forward | Empty |
| Commit | Strict descendant, unchanged round or handoff | RXGJ1 |
| Catchup | Same or later anchor, skip to the successor of a later round or handoff | RXGC1 |

Start requires both F and RXGF to be absent under the same writer
lock. A surviving selector without a pointer or a pointer without a
selector indicates damage. Stop and recover the original database.
Never initialize over a previously active database. Loss of both
records cannot be distinguished from first use by checking these two
keys alone.

A handoff changes the anchor and activates the next set at round one.
An unchanged set retains its exact authority digest. Once active,
ordinary `@storage.select` can still update the best head and eligibility
but must keep finality unchanged. Reserve `@heads.apply` for transactions
that already enforce the corresponding journal and selector rules.

## Journal

Integers are little-endian. The immutable key is ASCII RXGJ followed by
the publication revision as u64. Its row contains the following fields.

| Field | Bytes |
| --- | ---: |
| Repeated key | 12 |
| Previous revision and row digest, zero at initialization | 40 |
| Genesis hash, set ID, round and authority digest | 80 |
| Finalized signed header hash and posterior root | 64 |
| Kind in table order starting at zero | 1 |
| Verified evidence | Variable |
| BLAKE2b-256 of all preceding fields | 32 |

The mutable key RXGF holds the same four bytes, publication revision,
row digest and a 32-byte checksum over these 44 bytes. This pointer,
the immutable entry, the F selector and the catalog commit together.
Supply at least 229 bytes plus the larger of the prior and new proof
lengths for the row buffer.

## Recovery

Load the current heads and call `@progress.current` for that revision.
This checks the tip against the active selector and finalized identity.
Walk `@progress.previous` with each nonzero predecessor reference,
alternating disjoint row buffers. Reject a missing row or digest mismatch.
Rows borrow their buffers. Check each successor against its predecessor's
authorized history during [replay](../finality/APPLY.md) before trusting
recovered decisions.
Checksums detect damage. They cannot establish consensus or protect
against restoring an obsolete database. After an uncertain commit,
reload before making any further decision.

After `make setup`, run `python3 -B verification/storage/native_progress.py`
for the standalone native checks at `-O3`. Opaque proof bytes isolate
atomicity, including rollback after selector and journal staging followed
by a successful handoff and cold reopen. The host checks complete journal
bytes and durable rows against an independent model. It also builds valid
journals around missing or damaged application records to test refusal
without changing the original store.
