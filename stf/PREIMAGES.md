<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Preimage submissions

Import `<rx-stf:preimages>` with the [transition roots](README.md).
The [integration equations](../vendor/graypaper/text/accumulation.tex)
use two different account snapshots. Supply valid unique-key
[serialized entries](../types/STATE.md) and a typed `%Preimage` slice.
The entries may be unsorted. A projection must include every relevant
account, request and blob row. Account presence is determined by C(255, s).

- `@preimages.ordered(items)` checks the limit of 256 submissions and
  33,554,432 data bytes, then strict order by unsigned service ID and
  lexicographic bytes. Identical pairs fail.
- `@preimages.valid(prior, items)` also checks every service and pending
  request in the prior state. The request key uses the BLAKE2b-256 digest
  and exact data length. A pending history is encoded as one zero byte.
  An omitted request cannot qualify. Even a zero-length blob is present
  if its row exists.
- `@preimages.apply(prior, transferred, items, slot, storage, time)`
  checks admission before writing anything. It starts from the accounts
  after transfers and checks eligibility again. A deleted service, dropped
  request or newly fulfilled request is skipped. Each surviving request
  receives the singleton slot history and a new blob row. Other entries
  retain their values and positions. The result appends new rows in
  submission order. Sort by key before using an API requiring sorted rows.

Both input maps may share immutable data. Supply disjoint writable
`%StateEntry` storage for the transferred rows plus one row per eligible
item and five bytes of separate time storage for a nonempty batch. All
updated histories share those bytes. The returned prefix owns copied keys
and borrows the transferred values, submitted data and time bytes. Keep
that backing storage live and unchanged. Insufficient capacity returns
none and can change the disposable destination buffers. Neither input
map changes. An empty batch simply copies the transferred descriptors.

Provision statistics count admitted submissions once, even when transfers
subsequently remove a service or request. This module changes only records.
