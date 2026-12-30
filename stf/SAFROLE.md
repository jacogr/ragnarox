<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Safrole

These intermediate helpers follow [safrole.tex](../vendor/graypaper/text/safrole.tex)
and [header.tex](../vendor/graypaper/text/header.tex) at Gray Paper v0.8.1.
The linked transition checks proofs. The individual helpers below operate on supplied inputs.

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

## Authenticated transition

Import `<rx-stf:safrole>` and link the
[Bandersnatch verifier](../lib/crypto/bandersnatch/README.md).
Initialize the pinned setup for the selected profile before replay.
A missing setup fails any required commitment or ring verification.
Use `@config.tiny()` or `@config.full()`.

Call `@safrole.apply` with these inputs in order.

1. Supply the profile and a valid prior `%SafroleState` containing C(11),
   C(6), C(9), C(8) and C(4).
2. Pass prior staging keys C(7) and the raw sorted offender keys from
   **computed post-judgment** C(5). These differ from the offender marker.
3. Pass the decoded block and an inclusive wall-clock slot ceiling.
4. Provide one exclusive, disjoint `%SafroleWork`. The workspace covers
   the larger profile, including 1,023 validators, 600 slots, 16 ticket
   submissions and a staged header. Reuse it only after consuming the result.

Ticket ring proofs use the posterior pending commitment, posterior η₂
and each entry byte. An epoch change recomputes that commitment after
filtering even when there are no submissions. The selected author belongs
to posterior C(8). A fallback seal requires the scheduled key. A ticketed
seal must reproduce its scheduled identifier with the scheduled attempt.
Both use posterior η₃ and the canonical header excluding its final 96 bytes.
The entropy proof binds the verified seal output and has an empty message.
Only then is posterior η₀ available.

On failure discard the workspace. On success the optional result borrows
prior state, staging and workspace bytes. Keep them live and unchanged.
Use `state.active`, `state.previous`, `state.entropy` and `state.slot`
for downstream consumers alongside their separately retained prior inputs.
Publish only after all required transitions succeed. The caller still
validates block ancestry, extrinsic commitment and other subsystems.

`@safrole.isolated` accepts a slot, ceiling, submissions and a supplied
32-byte entropy output in place of a signed block and ceiling. It checks
ring proofs and derives markers but has no author, seal or entropy proof.
Use it only for isolated STF inputs.

## Signed replay

After the linked verifier setup, run the focused check on the pinned
`3044cc34256adc5fad4699935d04c24a41e7e5cd` vector checkout.

```sh
python3 -B verification/stf/safrolecheck.py /path/to/jam-test-vectors
```

The check authenticates four binary/JSON pairs in `traces/safrole`.
Steps 1, 10, 12 and 13 cover fallback, the winning marker, epoch
handover and ticketed sealing. All have empty prior judgments and no
new offenders. The archived JSON slot is a replay ceiling. No wall
clock is available. The check compares all five chapters and requires
unchanged destinations on rejection, including altered proofs, seed
inputs, markers, authors, a stale ceiling and a short destination.

The combined replay calls `@trace.safrole` with the signed tiny block,
post-judgment offender bytes, prior C(4), C(6), C(7), C(8), C(9), C(11),
ceiling, 32 KiB of scratch and a separate output buffer (16 KiB suffices).
It returns the byte count on success. C(4), C(6), C(8), C(9) and C(11)
each have a four-byte little-endian length followed by the chapter bytes.

## Isolated verification

Use the same pinned checkout and linked setup as above. On merged
master run the following command separately from ordinary tests.

```sh
python3 -B verification/stf/safrolecases.py /path/to/jam-test-vectors
```

The runner authenticates each profile's complete manifest of binary
and JSON files. It separately verifies the 590,320-byte SRS with SHA-256
`1d7d27e4f5f3c6190989bea58803180d3e19f725a57069392a405ac78b233c7d`.
It re-encodes each JSON pair and checks every binary byte, including the
fixture error code. Only the original input and prior-state prefix enters
the native adapter. Successful results must match both marker options and
the entire posterior state. The Gray Paper specifies rejection without
assigning the fixture's error codes. A protocol rejection must preserve
the destination and the fixture must preserve its prior state. Decode
and serialization failures fail the runner.

| Profile | Cases | Accepted | Rejected | Tickets in accepted batches |
| --- | ---: | ---: | ---: | ---: |
| Tiny | 25 | 17 | 8 | 16 |
| Full | 29 | 20 | 9 | 22 |

These cases supply the entropy output and post-judgment offenders.
The archived slot doubles as the ceiling. Neither a signed header nor
independent wall-clock evidence is available. The ticket counts exclude
rejected batches, even when some proofs were verified before rejection.

## Before sealing

`@safrole.prepare` takes the same prior state, staging keys and post-judgment
offenders as signed import, plus the proposed slot, inclusive ceiling,
ticket submissions and a separate workspace. It checks the slot, rotates
keys, derives markers and verifies the submitted tickets. An empty batch
can be used to discover the pending ring before gathering submissions.
Repeat preparation with the final batch before sealing.

The returned view borrows the inputs and workspace. Its submission seed
is posterior η₂. Its seal seed is posterior η₃. The sealer is the exact
32-byte fallback key or 33-byte ticket for the proposed slot. The result
has no current entropy yet and cannot be published as state. Signed import
independently prepares the block, checks its markers, verifies both proofs
and completes the entropy update.
