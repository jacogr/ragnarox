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
