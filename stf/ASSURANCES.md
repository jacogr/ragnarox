<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Assurances

## Resolving authenticated votes

Use `@assurances.resolve(config, slot, prior, posterior, judged, votes, slots)`
from `<rx-stf:assurances>` for the
[available report equations](../vendor/graypaper/text/reporting_assurance.tex).
This low-level helper requires counts from already authenticated assurances.
It cannot validate signatures or accept an extrinsic.

Supply the header slot, prior and posterior active validator counts,
one post-judgment assignment (ρ†) and one vote count per core. Even a
single vote requires a live assignment. A strict supermajority of the
prior set yields an available report. The output assignments (ρ‡) clear
those cores, all assignments aged at least five slots and every assignment
when the active count changes. Available reports remain in ascending core
order even on expiry or resize. Installing new guarantees is a later step.

Give `%AssuranceOutcome` separate writable slices for one assignment per
core and one report per available core. Reserve a report per core for
worst-case capacity. The slices must be mutually disjoint and separate
from inputs. Results borrow the output prefixes and retain nested input
views. Keep all backing storage live. Invalid dimensions, prior population
counts, report positions, impossible votes or short outputs return
`none` before either destination changes.

Only the prior voting population is validated here. The posterior count
serves only to detect a resize. Safrole admits the actual posterior set.
The isolated tiny six-to-three example exercises the resize rule outside
the Safrole domain. Three validators cannot form a valid C(8) chapter.

## Signed admission

Call `@assurances.apply(config, slot, parent, active, posterior, judged,
items, slots)` from `<rx-stf:assurancecheck>`. Supply the header slot and
parent hash, **prior** active validator keys, posterior validator count,
post-judgment assignments, assurances in original order and disjoint
output storage as above. Header linkage and the validator transition
belong to the caller. The implementation supports up to 341 cores.

Each validator index must occur once at most, in increasing order.
The bitmap spans exactly the configured core count with zero high padding.
Only occupied cores may receive votes. Every signature, including one over
a clear bitmap, is checked with the indexed prior Ed25519 key. The signed
message consists of the 13 ASCII bytes `jam_available` followed by
Blake2b-256 of the parent hash and packed bitmap, with no length prefixes.
The dollar sign in the Gray Paper denotes the ASCII string.

Malformed input, a failed signature or insufficient capacity returns
`none`. No destination changes until the entire batch has passed.
Use this entry point for extrinsic admission. The count helper alone
cannot establish that any validator attested.
