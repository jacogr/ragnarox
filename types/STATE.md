<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# State serialization

[Gray Paper v0.8.1](../vendor/graypaper/text/merklization.tex) defines three
forms of `C`. Import `<rx-types:statekey>` with the hash and codec import
roots. Each constructor overwrites all 31 bytes of a caller-owned
`%StateKey`. Keys do not depend on trie storage or value encoding.

| Constructor | Layout |
| --- | --- |
| `@state.key.component(i, out)` | One chapter byte followed by 30 zeros. |
| `@state.key.service(i, service, out)` | Chapter byte followed by the little-endian service bytes at offsets 1, 3, 5 and 7. Other bytes are zero. Chapter 255 addresses an account. |
| `@state.key.record(service, input, out)` | Service bytes at offsets 0, 2, 4 and 6. Fill the remaining positions in order with the first 27 bytes of Blake2b-256 of the entire input. |

Supply a `%ServiceId` and, for inner records, a borrowed `%Bytes` containing
the complete preimage. Prefix a storage key with the four little-endian
bytes of 2³² − 1. Prefix a preimage hash with 2³² − 2 for a preimage
record or with the requested length for a request record. The constructor
adds no prefix. The input need only live through the call.

Key construction alone says nothing about presence. A serialized mapping
omits absent records and retains present records with zero-length values.

## Authorizer pools and queues

Import `<rx-types:stateauth>` and choose the chain's `%Config`.
[Authorization](../vendor/graypaper/text/authorization.tex) fixes the outer
core count. Both chapters preserve core order without an outer prefix.
The [limits](../vendor/graypaper/text/definitions.tex) apply to each core.

- C(1) uses `@state.pools.read(reader, config, slots)`. Supply one
  `%AuthPool` per core. Each `hashes` view borrows zero through eight
  consecutive 32-byte hashes. Only the hash count is prefixed.
  `@state.pools.write(writer, config, pools, stage)` checks the slot
  count and each complete hash before committing. Reserve up to
  `257 * cores` disjoint bytes for staging.
- C(2) uses `@state.queues.read(reader, config)` and
  `@state.queues.write(writer, config, queues)`. The `%AuthQueues` view
  borrows exactly `2560 * cores` bytes. Each core contributes 80 hashes
  without an inner prefix.

Reads borrow the input and any supplied slots. Keep both live and unchanged
while using the result. Slots must be disjoint from the input. Failed reads
preserve the cursor and may change scratch. Failed writes preserve the
cursor and destination. Staging must be separate from input and output.
Both writes permit overlapping source and destination bytes. The field
readers leave trailing bytes for the caller to check.

See [state verification](../verification/state/README.md) for the independent
tiny snapshot comparisons.

## Recent history

Import `<rx-types:statehistory>` with `-I rx-merkle=merkle` for C(3).
[The serialization rule](../vendor/graypaper/text/merklization.tex)
orders the block fields as header hash, accumulation superpeak, state
root, four-byte little-endian slot and package dictionary. The abstract
[history tuple](../vendor/graypaper/text/recent_history.tex) lists the
state root earlier. In the pinned storage step 20 post-state, the
penultimate record's third hash matches the supplied pre-state root.

There are at most eight blocks. Each dictionary has one canonical count
and up to one 64-byte pair per core. The first 32 bytes of each pair are
the package hash. Keys must increase strictly in unsigned byte order.
The second hash is the corresponding segment root. The counted belt
follows the blocks and preserves every optional peak position.

- `@state.history.read(reader, config, blocks, peaks)` returns a
  `%RecentHistory` backed by caller-provided `%RecentBlock` and `%Peak`
  slots. Provide disjoint live slots for both sequences. Block hashes
  and package pairs borrow the input. The reader copies peak digests.
  Keep input and slots live and unchanged while using the result.
  A short or invalid field preserves the reader but may change slots.
- `@state.history.write(writer, config, history, scratch)` stages the
  full value, including [MMR encoding](../merkle/README.md), in disjoint
  byte scratch. Provide at least the encoded length. Failure preserves
  the writer and destination. The input and destination may overlap.

The field codec checks shape and ordering. Comparing entries across
blocks requires separate checks of the supplied history and output log.

## Accumulation outputs

C(16) in `<rx-types:stateoutput>` encodes a natural count followed by
`%AccOutput` tuples in supplied sequence order. Each tuple has a four-byte
little-endian service identifier and a 32-byte output hash. Empty logs
encode as a single zero count.

- `@state.outputs.read(reader, slots)` borrows caller slots and the
  hash bytes in the original input. Supply disjoint slots for every
  tuple and retain both buffers while using the result. A failed read
  preserves the cursor and can modify slots.
- `@state.outputs.write(writer, items, scratch)` requires disjoint
  scratch for the complete encoding. The input and destination may
  overlap. Failure preserves the destination and cursor.
- `@state.output.stage(stage, item)` encodes a single 36-byte leaf
  into separate temporary storage without a count. Discard the stage
  on failure because it can contain a partial tuple.

## Service accounts

Import `<rx-types:stateaccount>` for the value at `C(255, s)`. The fixed
105-byte tuple holds the following fields in wire order. Numbers are
unsigned and little-endian.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 1 | Required zero |
| 1 | 32 | Code hash |
| 33 | 8 | Supervisor identifier and creation slot, four bytes each |
| 41 | 48 | Balance, supervisor balance, minimum accumulation gas, minimum memo gas, octet count and gratis offset, eight bytes each |
| 89 | 16 | Item count, creation slot, last accumulation slot and parent service identifier, four bytes each |

`@state.account.read(reader)` returns a `%ServiceAccount` with a borrowed
code hash. Keep the source live and unchanged while using that view.
`@state.account.write(writer, account)` stages the tuple locally so the
source and destination may overlap. On failure both operations preserve
the cursor and a failed write preserves the destination.

The wire codec retains the supplied counters. Checking usage against
the [service dictionaries](../vendor/graypaper/text/accounts.tex)
requires the associated records, which have separate state keys.

## Inner service records

Import `<rx-types:staterecord>`. A `%StateEntry` owns its key and borrows
its value. Supply disjoint inputs, output and scratch. Keep each borrowed
value live and unchanged for the lifetime of the mapping. Constructors
return false on invalid field widths or insufficient capacity. On failure
the output entry stays unchanged and scratch may have been used.

- `@state.storage(service, key, value, work, out)` needs four scratch
  bytes plus the raw key length. The row borrows the raw value.
- `@state.preimage(service, hash, value, out)` encodes the supplied
  dictionary key and borrows the preimage. Callers establish the
  correspondence between that hash and the preimage.
- `@state.request(service, hash, length, times, storage, out)` accepts
  lengths below 2³² − 2 per [definitions](../vendor/graypaper/text/definitions.tex).
  The row borrows the first `1 + 4 * count` bytes of caller storage.
  A `%RequestTimes` holds zero through three slots. Its encoded value
  starts with the count, so even an empty history occupies one byte.
  `@state.times.read(reader)` returns owned slots and preserves the
  reader on failure.

Collect one row per present key. For a unique-key slice,
`@state.lookup(entries, key)` returns the borrowed value, including
a present empty slice. An omitted key returns `none`. Lookup uses
exact equality and accepts any row order.

## Safrole, entropy and validator sequences

Import `<rx-types:statesafrole>` for the
[Safrole state](../vendor/graypaper/text/safrole.tex). The caller selects
the chain configuration. Reads borrow the input and any supplied slots.
Keep them live and unchanged while using the decoded values. Supply
mutually disjoint input, validator and ticket buffers for reads. For
writes with scratch, reserve the encoded length in storage separate
from input and destination. The destination can overlap the input.
Failures preserve the cursor and destination but may modify scratch.

- C(7), C(8) and C(9) encode staging, active and previous validators.
  `@state.validators.read(reader, config, slots)` and
  `@state.validators.write(writer, config, items, scratch)` use a natural
  count and 336 bytes per validator, in index order. Each count must be
  a multiple of three from 6 through three times the core count.
- C(4) uses `@state.safrole.read(reader, config, keys, tickets)` and
  `@state.safrole.write(writer, config, state, scratch)`. The pending
  validator sequence precedes a 144-byte ring root. Tag zero selects
  33-byte tickets and tag one selects 32-byte fallback keys. The
  borrowed `sealers` field has one fixed-width element per epoch slot.
  The final accumulator has its own count and at most one epoch of
  stored tickets. The codec preserves ticket entry bytes. It does not
  validate signatures, derive the ring root or execute ticket selection.
- C(6) uses `@state.entropy.read(reader)` and
  `@state.entropy.write(writer, entropy)`. The borrowed `hashes` view
  contains the accumulator and three historical hashes in order.

## Judgements, time, privileges and accumulated hashes

Use `<rx-types:statecontrol>` for C(5), C(12) and C(15). All three borrow
the input. Keep any supplied slots and input bytes live and unchanged.
Use disjoint slots and input. For each write supply disjoint scratch for
the entire encoding. Input and output bytes may overlap. On failure the
cursor and destination stay unchanged, but scratch and slots may change.

- C(5) uses `@state.judgements.read(reader)` and
  `@state.judgements.write(writer, sets, scratch)`. The good, bad and
  wonky report hash sets precede the set of offender keys. Each has
  a natural count and strictly increasing 32-byte elements.
- C(11) uses `@slot.read(reader)` and `@slot.write(writer, slot)` from
  `<rx-types:primitive>` directly. The slot is four bytes.
- C(12) uses `@state.privileges.read(reader, config, slots)` and
  `@state.privileges.write(writer, config, privileges, scratch)`. The
  manager, one assigner per core, delegator and registrar are four-byte
  service indices. The counted `%AlwaysAcc` rows pair each service with
  eight bytes of gas. Service indices must increase in unsigned numeric
  order. The `assigners` view retains the fixed array in core order.
- C(15) uses `@state.accumulated.read(reader, config, slots)` and
  `@state.accumulated.write(writer, config, sets, scratch)`. Supply one
  `%Bytes` slot per epoch position. Each counted set uses the same
  element order as C(5). There is no outer count.

`@state.hashes.read(reader)` decodes one counted set. Its counterpart
`@state.hashes.stage(stage, items)` writes into temporary storage.
Discard the stage on failure because it can contain a partial field.

## Activity statistics

Use `<rx-types:stateactivity>` for C(13). Pass an `%Activity` with
four disjoint writable slices to `@state.activity.read(reader, config,
slots)`. The result borrows the populated prefixes of those slices.
Keep them live and unchanged while using the result. Input bytes may be
released after decoding. A failed read leaves the cursor unchanged and
can alter the slots.

The current and previous validator sequences each carry their own
natural count, checked against the profile. Exactly one tuple per core
follows in core order without another count. The counted service table
uses strictly increasing unsigned four-byte service indices. All counters
and gas totals use canonical general naturals in the order specified by
[statistics.tex](../vendor/graypaper/text/statistics.tex).

Give `@state.activity.write(writer, config, value, scratch)` disjoint
scratch for the entire encoding. On failure only scratch can change.

Use `@service.stats.stage(writer, rows)` from `<rx-types:stateactivity>`
to encode just the counted C(13) service table in a disposable writer.
Supply strictly increasing service indices. A failed stage may have
written a prefix, so discard that writer and its buffer on failure.

## Assignments and ready reports

Use `<rx-types:statework>` for C(10) and C(14). These codecs handle
structural wire data. They do not execute reports or decide whether
the state transition is valid.

- `@state.assignments.read(reader, config, slots, digests)` takes one
  `%Assignment` slot per core. Each position starts with a presence
  byte. Occupied positions carry a complete guarantee, including its
  slot and credentials, followed by a separate assignment timestamp.
  `@guarantee.wire.read` and `@guarantee.wire.stage` in
  `<rx-types:guarantee>` handle a single guarantee. Discard a failed
  stage. Core ordering across a block remains a sequence check.
- `@state.ready.read(reader, config, slots, records, digests)` takes one
  `%ReadySlot` per epoch position and one `%Ready` per report across all
  positions. Each position starts with its report count. Each report
  precedes a counted set of strictly increasing dependency hashes.

Both readers use one `%WorkDigest` slot per result across all reports.
Keep the input bytes and all disjoint caller buffers live and unchanged
while using the returned views. Failure preserves the reader cursor and
can alter the buffers. The corresponding `@state.assignments.write` and
`@state.ready.write` take a writer, configuration, populated slice and
disjoint scratch for the complete chapter. A failed write can change
scratch only.

## Assemble a serialized state

Use `@state.map(chapters, extra, storage)` from `<rx-types:statemap>`
after encoding the values. Supply exactly sixteen `%Bytes` views in
chapter order. Position zero is C(1). The mapping layer accepts already
encoded values and does no field validation.

For C(255, s), pass the service index and encoded account bytes to
`@state.account.entry(service, value)`. Combine these entries with the
inner service records and any preserved opaque rows in `extra`. Sort by
unsigned lexicographic order of the complete 31-byte key. Each key must
be unique and distinct from every chapter key. A zero-length byte view
is present. Omit an optional service row to represent absence.

Supply disjoint storage for at least `16 + extra.len` entries. The result
uses that prefix, chapters first, then the extra rows in their original
order. It copies keys and borrows values. Keep all value bytes live and
unchanged through lookup or hashing. The input descriptor arrays can be
released after assembly. A wrong chapter count, insufficient capacity,
duplicate, chapter collision or out-of-order key returns none and leaves
storage untouched.

The [verification consumer](../verification/state/bridge.xlls) converts
each row to a trie entry by copying its key and borrowing its byte view.
For N rows, supply N trie entries and N scratch indices of type `i64`
to compute the [trie root](../trie/root.xlls). No trie import is needed
by the state codecs.
