<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Safrole

These intermediate helpers follow [safrole.tex](../vendor/graypaper/text/safrole.tex)
and [header.tex](../vendor/graypaper/text/header.tex) at Gray Paper v0.8.1.
They do not authorize a block or validate a proof.

## Slots and keys

Import `<rx-stf:safrolekeys>`. Supply the prior state slot, proposed header
slot and an explicit inclusive ceiling to `@safrole.phases`. The caller
converts wall time since the JAM epoch to whole slots. The proposed slot
must strictly exceed the prior slot. The result gives both slot phases,
whether the epoch changed and whether it advanced by exactly one.

Pass these phases and the prior previous, active and pending validator
sets to `@safrole.rotate`. Within an epoch all three sets remain borrowed
from prior state. Any epoch change, even after skipped epochs, rotates
once. Prior active becomes previous, pending becomes active and the
filtered staging set becomes pending. Counts may differ independently.

`@safrole.filter(config, keys, offenders, slots)` applies Φ to the
supplied set using the post-judgment C(5) offender bytes in strict
ascending order. Safrole applies it to incoming staging keys. Reports
can separately apply it to the relevant guarantor sets. Each occurrence
of an offender keeps its position and receives the complete null tuple.
The Ed25519 field starts with 2. All other bytes are zero.

Keep all source bytes and retained descriptor arrays alive and immutable.
Provide separate slots for at least the input count when filtering.
The result borrows these slots and either original or static bytes.
All fallible checks finish before the first destination write.

## Entropy, schedule and markers

Import `<rx-stf:safroleschedule>`. Pass the four prior C(6) hashes and
the epoch change flag to `@safrole.history` to borrow posterior η₁, η₂,
η₃ in order. This suffix is available before proof verification.
`@safrole.entropy` writes a new 128-byte buffer after receiving a complete
32-byte entropy output. The new η₀ hashes prior η₀ and that output.
The isolated STF supplies the output. A block must authenticate it.

Pass the validated phases, prior C(4), prior C(6) and rotated keys
to `@safrole.schedule`. The valid prior accumulator is already ordered
and unique. The contest closes at phase 10 in tiny and 500 in full.
A saturated accumulator produces a winning marker only when crossing
this boundary within an epoch. Its outside-in order also determines
the next slot schedule when advancing exactly one epoch from a closed
contest. Otherwise an epoch change draws a fallback schedule from
posterior η₂ and posterior active keys. An epoch marker contains prior
η₀ and η₁ followed by every posterior pending Bandersnatch/Ed25519 pair.

Provide disjoint staging space for 64 bytes per pending validator plus
33 bytes per slot. The result can borrow the prior schedule, prior entropy
and this storage. Keep those live and unchanged. Discard staging bytes on
failure. `@safrole.markers` compares the derived fields with the unsigned
header including absent markers. Neither helper authenticates the seal.

## Ticket admission

Use `@safrole.window` before verifying the batch. The tail permits only
an empty batch. Pass verified ticket identifiers to `@safrole.accumulate`
with the posterior pending count and separate storage for up to one epoch
of ticket descriptors. Keep the identifier bytes live through serialization.

Gray Paper v0.8.1 bounds the attempt by
`attempt < ceil(2 × epoch / posterior pending count)`.
The tiny README's static value of three would exclude a valid attempt
of three at six validators. With six validators in full the last valid
attempt is 199. A resize changes the bound immediately.

Both sequences must be strictly ordered by identifier. Every submission
must be disjoint from the prior accumulator, even when the epoch changes.
The new competition starts empty on a reset. Otherwise the best epoch's
worth of identifiers survive the sorted merge. Reject the entire batch
if any new ticket would be dropped.
