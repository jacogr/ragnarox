<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Service accounts

## Footprint and funding

[Gray Paper v0.8.1 §9](../vendor/graypaper/text/accounts.tex), equation
`eq:deposits`, defines the footprint and minimum balance. Both profiles
use the [same prices](../vendor/graypaper/text/definitions.tex).
Import [the pure accounting functions](footprint.xlls) from
`<rx-stf:footprint>` and `%ServiceAccount` from `<rx-types:stateaccount>`.

| Present dictionary entry | Items | Octets |
| --- | ---: | ---: |
| `@footprint.storage(keyLength, valueLength)` | 1 | 34 + keyLength + valueLength |
| `@footprint.request(length)` | 2 | 81 + length |

Supply unsigned 64-bit lengths. For logical storage operations use
the explicit 32-bit `bloblength` domain in [definitions.tex](../vendor/graypaper/text/definitions.tex)
for each key and value. The general blob notation in
[notation.tex](../vendor/graypaper/text/notation.tex) describes byte
sequences. The raw state codecs continue to preserve those bytes.
Request lengths must be below 2³² − 2 because the top two prefixes
identify preimages and storage. Invalid lengths return `none`.
An absent entry has a zero-initialized `%Footprint`. A present empty
entry incurs the fixed charge. The request reserves space for the
preimage throughout its history, so delivery, changes to request times
and temporary unavailability have no additional cost.

The [C(255,s) codec](../types/stateaccount.xlls) preserves the counters.
Decoding alone cannot verify them. Use the counters from a trusted
genesis or a validated prior state whose updates maintained this
invariant. Hashed state keys alone cannot recover original key lengths.
To derive the totals from complete logical dictionaries, start with
zero counters and fold each distinct storage and request entry once.

`@account.replace(account, old, new)` returns a copy with the old
contribution subtracted and the new one added. Use zero for the missing
side on insertion or removal. It returns `none` on underflow or overflow
of the 32-bit item count or 64-bit octet count. The caller must establish
the actual previous entry and commit the projected counters and record
change together after the applicable funding and permission checks.
The copy borrows the same code hash.

`@account.minimum(account)` computes
`max(0, 100 + 10 × items + octets − gratis)` and returns `none` if
the result cannot fit the eight-byte info field. `@account.funded(account)`
compares regular plus supervisor funds to the exact threshold, accepting
equality. Both sums use widened arithmetic. Funding confers no authority
to spend protected funds.

Run [the focused cases](../tests/stf/footprint.xlls) with
`tools/native-xllc test tests/stf/footprint.xlls -O0` and repeat at `-O3`.
