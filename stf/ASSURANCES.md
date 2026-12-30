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
