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

## Signed tiny replay

Use the [pinned JAM vectors](../verification/stf/README.md) at
`3044cc34256adc5fad4699935d04c24a41e7e5cd` (CC0-1.0, JAM v0.8.1).
Run the generated tests without external files. Run the trace command
on master with the local vector checkout after setup.

```sh
python3 -B verification/stf/test_preimages.py
python3 -B verification/stf/preimages.py /path/to/jam-test-vectors
```

The adapter decodes each original signed block and checks admission
against the supplied prior map. It also checks native record keys and
values against an independent JSON and hashlib projection. The pinned
traces do not include the accounts immediately after transfers. For
each submitted pair the adapter therefore predicts the two changes
assuming its account and pending request survive unchanged. Only then
does it compare posterior entries and rebuild the root with those
substitutions. A mismatch cannot identify a deleted account or request.

On the pinned eight families, all 1,000 blocks decode, 61 blocks carry
117 submissions and all 117 pass prior admission. The 234 predicted
rows and 61 mixed roots match. Integration eligibility is unobservable
for all 117 submissions. The remaining 939 blocks have no substitutions.
The replay does not execute transfers, check signatures or cover full
block traces. Adapter capacities match the tiny block checker (256
preimages, two guarantees, 32 digests, six assurances and 16 verdicts).

## Isolated preimage cases

Run the generated checks without external files. Run the nine isolated
cases per profile on master against the same pinned checkout.

```sh
python3 -B verification/stf/test_preimages_cases.py
python3 -B verification/stf/preimages_cases.py /path/to/jam-test-vectors
```

The verifier authenticates each profile's nine binary and nine JSON
files with SHA-256 over sorted checksum lines. It reconstructs the
complete binary framing independently from JSON before passing the
original input prefix to xllc. Account projections use C(255, s) presence
markers and exact blob and request keys. No unprovided account fields
are inferred. The isolated model has no transfers, so both admission
and integration receive the same prior accounts.

Each profile has four accepted batches and five rejected
batches, including duplicates, ordering errors, unrequested data and
already supplied data. The error labels belong to the fixtures. Rejection
must leave the original state unchanged. On acceptance the verifier
compares all account records and serialized service counters. The prior
statistics are empty, and admitted submissions feed
`@statistics.services` once with no other activity. The 256-item case
exercises the maximum batch count. Generated tests cover the 32 MiB
limit independently because no oversized fixture is supplied.
