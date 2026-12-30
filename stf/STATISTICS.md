<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Statistics

## Validator rows

Use `@statistics.validators(config, prior, input, extrinsic, slots)` from
`<rx-stf:statistics>` for the first two C(13) sequences. Follow the
[validator equations](../vendor/graypaper/text/statistics.tex) with
admitted block fields and the reporting stage’s Ed25519 keys.

- Supply the prior C(13) current and previous slices as `%EpochStats`.
  Current indices correspond to the prior active validators.
- Supply prior and header slots, header author index, the **posterior**
  active validator keys and reporter keys as `%ValidatorInput`. Resolve
  credential indices under the applicable rotation before calling.
  Repeated keys count once. Unmatched reporters receive no credit.
- Assurances credit the old accumulator. An epoch change moves it to
  previous and starts current at zero with the posterior active count.
  Author and reporter credit always goes to the posterior accumulator.
- The admitted extrinsic supplies ordered assurances, ticket submissions
  and preimages. Only payload bytes contribute to preimage size.

Give `slots` two mutually disjoint writable slices separate from all inputs.
Current needs one row per posterior active validator. Previous needs the
prior current length on rotation and the prior previous length otherwise.
The result borrows these output rows only. Counts must satisfy the profile.
Invalid dimensions, nonadvancing slots, malformed key widths, invalid
indices, ticket shape, short output or unsigned 64-bit overflow return
`none` without changing either output. This function does not validate
signatures or resolve validator assignments.

## Service rows

Use `@statistics.services(extrinsic, accumulation, work)` from
`<rx-stf:statisticsservices>` with admitted block fields and the supplied
accumulation dictionary in strictly increasing unsigned service-ID order.
Each `%AccumulationStats` carries a service ID, accumulation and transfer
counts and gas. Include keys with zero totals. Pass an empty dictionary
only when no accumulation statistics are present or when explicitly
computing a projection without those fields.

The result contains one row per distinct service across incoming digests,
submitted preimages and accumulation keys. Each digest contributes its
actual gas and counters even on refinement failure. Count every submitted
preimage and its payload length once, independently of later integration.
All counters are unsigned 64-bit values.

Supply one disjoint disposable `%ServiceStats` slot per distinct service.
Success returns the live prefix sorted by unsigned service ID. On short
storage, unordered or duplicate accumulation keys or overflow, the function
returns `none`. Discard work on failure. Commit only the successful slice
to state. Neither inputs nor any previously committed rows may alias work.

## Core rows

Use `@statistics.cores(config, extrinsic, available, work)` from
`<rx-stf:statisticscores>`. Supply the admitted extrinsic and a separate
slice of newly available work reports from assurance processing.
Incoming reports contribute their bundle length and digest loads.
Popularity counts set assurance bits per core. Only newly available
reports contribute data load, with 4,104 bytes per segment after rounding
the padded segment count up to the nearest integer.

Reserve one disposable `%CoreStats` row per configured core, separate
from inputs and committed state. Success returns all rows in core order,
including zero rows. Short storage, invalid report cores, malformed
assurance bitmaps, excessive segment counts or unsigned 64-bit overflow
return `none`. Discard work on failure.
