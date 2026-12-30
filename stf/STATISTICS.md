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
