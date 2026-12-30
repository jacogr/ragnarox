<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Disputes

The structural helpers in `<rx-stf:disputes>` follow the
[Gray Paper judgments equations](../vendor/graypaper/text/judgments.tex).
They do not verify signatures or authorize a block. Use them only for
intermediate calculations. Never publish their results as admitted state
without the remaining evidence and signature checks.

## Classification

Give `@disputes.classify(config, judges, prior, disputes)` a valid prior
C(5) and the prior slot and validator sets in `%Judges`. The current epoch
is derived from that slot, even if the new block crosses an epoch boundary.
Epoch zero has no predecessor. Each verdict selects its own set, and the
quorum and validator indices are checked against that specific set.
The dispute codec checks wire widths and ordering. Previously judged report
hashes and mixed votes outside the one-third threshold fail.

The returned `%Decisions` stores up to sixteen classifications in verdict
order and borrows their target hashes. Only the first `count` elements are
live. A good decision has all votes positive, a bad decision has none and
a wonky decision has exactly one third of the validator set voting yes.
Both flags are clear for a wonky decision.

## Assignment correction

`@disputes.assignments(config, prior, decisions, slots, scratch)` takes the
prior C(10) assignments and this block's classifications. Provide a
disjoint writable assignment slot per core, up to 341, and separate scratch
for the largest encoded occupied work-report. Scratch can be empty if
there are no nonpositive decisions. The hash covers the wire report alone.
A matching bad or wonky decision clears the whole core descriptor. No core
changes position. The result is the intermediate ρ† used before assurances.

All fallible report encodings complete before output descriptors change.
On failure discard scratch. Keep the original backing bytes and digest
slots live and unchanged while retained descriptors are in use.

## Evidence and header order

`@disputes.evidence(config, judges, prior, disputes)` includes structural
classification and checks offender relationships. The result borrows the
target and key bytes. It neither validates signatures nor publishes C(5).

A culprit must reference a bad report. A positive fault vote requires
a bad report, a negative vote a good report. Both prior and new verdicts
qualify. Every new good verdict requires a matching fault. Bad verdicts
do not require a minimum culprit count.

The first `count` elements of `%Findings.keys` follow the header marker
order. Use the named Ed25519 key fields as specified by
[header.tex](../vendor/graypaper/text/header.tex) and the wire schema.
The positional shorthand in the marker equation does not place the key
first in the encoded tuples. Culprits precede faults. Each list must
have strictly increasing keys. A key can occur once in each list and
then appears twice in the marker. Only membership in the prior offender
set disqualifies a key. The C(5) offender union retains it once.

`@disputes.stage(prior, findings, storage)` uses the findings returned by
`@disputes.evidence` for the same prior state. It stages the marker followed
by the four sorted C(5) sets. Supply disjoint storage for all prior bytes,
32 bytes per new verdict, 32 per distinct new offender and 32 per marker
entry. These are raw elements without count prefixes. The result borrows
only this storage. Keep it live and unchanged. Discard its contents on
failure or failed signature verification. The prior state stays untouched.
