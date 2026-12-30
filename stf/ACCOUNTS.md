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

## Service journal

Import [the service view](services.xlls) from `<rx-stf:services>`.
`@services.init(prior, changes, arena)` borrows a unique-key dictionary
of immutable `%StateEntry` records, a writable slice of `%ServiceChange`
rows and a writable byte slice. Use disjoint, live buffers and a single
writer per journal. The prior may be unsorted. Keep scratch disjoint from the
entire journal, immutable prior, input key and payload. Storage key
construction writes the prefix before reading the key, and a write
copies the payload later. Inputs may borrow retained journal values
but must stay disjoint from the writable suffix. Treat the view and
its marks as private. Only the first `count` changes and `used` bytes
are live. A failed operation may dirty unused space.

`@services.mark(view)` captures the current prefix. Pass a mark from
the same invocation to `@services.restore(view, mark)` to discard later
changes. A discarded prefix fails validation even if its final row has
since been reused. Discard invalidates all borrows into the suffix.
Marks expire when the view is reinitialized. Reads and writes require
no interpreter state.

### Reading

Each typed read returns an optional record with `present` and `value`.
Absence has a successful result with `present = false`. Read the value
only when present. A malformed record or local error returns `none`.
Bytes and account code hashes borrow the prior or retained journal.
The newest entry wins, including a deletion. Inner dictionary reads
address a single record. Check account existence separately.

| Call | Result and checks |
| --- | --- |
| `@services.account(view, id)` | `%AccountRead` with a fully decoded C(255,s) record |
| `@services.storage(view, id, key, scratch)` | `%DataRead` with the raw value, including present empty. Supply 4 + key length bytes of scratch |
| `@services.request(view, id, hash, length)` | `%RequestRead` with a complete `%RequestTimes` sequence, including an empty solicitation |
| `@services.preimage(view, id, hash)` | `%DataRead` checked against the digest and matching request key under `eq:preimageconstraints`, independent of historical availability |

### Staging changes

`@services.put(view, id, account)` copies encoded metadata, including
the code hash. `@services.delete(view, id)` masks the metadata alone.
Both return false on local failure. The caller establishes authority,
funding and counter consistency for these low-level operations and
must verify emptiness before deleting an account.

`@services.write(view, id, key, change, scratch)` accepts a `%DataRead`
for the desired entry. Use a zero-initialized record for deletion.
An explicit present empty value is supported. The Appendix B caller
checks permissions and maps a zero-length host write to deletion.
The same scratch rule as for storage reads applies. The service must exist.

A successful write copies the payload and stages the adjusted account
in one publication. The result is true on success, false for a counter
overflow or insufficient funds and `none` for invalid input, inconsistent
prior counters or resource failure. Both refusal paths preserve the
previous live prefix. The journal cannot verify unrelated counters
or recover logical keys from hashed records.

Run `tools/native-xllc test tests/stf/services.xlls -O0` and repeat at
`-O3` for [journal and dictionary cases](../tests/stf/services.xlls).

## Availability and authority

[Service policy](servicepolicy.xlls) imports the same journal. Use
`<rx-stf:servicepolicy>` for the following reads and predicates.

* `@services.available(history, slot)` implements `eq:historicallookup`.
  Empty histories are unavailable. A single opening includes its slot.
  The second marker closes the first interval exclusively, and the third
  opens a second interval inclusively.
* `@services.historical(view, id, hash, slot)` uses the request for the
  actual stored length. `@services.code(view, id)` instead resolves the
  account code hash directly under §9 Code and Gas. Both return optional
  `%DataRead`. A missing service gives absent code. Callers validate
  program format in the invocation layer.
* `@services.supervisor(view, target)` implements `eq:effectivesupervisor`.
  Call on an existing target. A missing designated supervisor or a
  different creation slot returns the target itself. A missing target
  or malformed account returns `none`. For ordinary writes permit the
  target or this effective supervisor. Changing the supervisor or
  spending protected funds requires the effective supervisor.
* `@privileges.assigner(config, privileges, core)` returns the decoded
  service ID or `none` for an invalid index or packed extent.
  `@privileges.bless(config, caller, prior, proposed)` evaluates the
  [Appendix B](../vendor/graypaper/text/pvm_invocations.tex) permission
  predicate for two decoded, canonical privilege sets. Only the prior
  manager may change the manager or always-accumulate dictionary.
  Delegator, registrar and each core owner may transfer the roles they
  hold. Invocation code handles sentinels, duplicate entries and register
  ranges. Concurrent changes are resolved during accumulation.

Run `tools/native-xllc test tests/stf/servicepolicy.xlls -O0` and repeat
at `-O3` for [policy cases](../tests/stf/servicepolicy.xlls).

## Solicitation, provision and expunging

The [service journal](services.xlls) implements the dictionary transitions
from [Appendix B](../vendor/graypaper/text/pvm_invocations.tex) and
[§12 preimage integration](../vendor/graypaper/text/accumulation.tex).
Supply a consistent prior state, validated request lengths, the block slot
and the selected profile period. The invocation layer first checks the
register domain, target and caller permissions in host-call order.
Optional results reserve `none` for invalid local inputs and failures
such as insufficient journal space. An unsuccessful transition never
publishes partial metadata or dictionary entries.

* `@services.create(view, id, account, length)` requires an unused ID
  and a funded account with the counters for one code request. It stages
  both the supplied metadata and that empty request or returns false.
  The caller chooses the ID, metadata and source of funds.
* `@services.solicit(view, id, hash, length, slot)` reserves two items
  and 81 + length bytes for a new request. For a two-marker request,
  it appends the reopening slot without charging again. The result is
  0 for success, 1 for an invalid transition and 2 for insufficient
  funds or overflow.
* `@services.provide(view, id, bytes, slot)` computes the digest and
  stages the payload with its opening slot only if the exact request
  remains empty. It returns false for an ineligible provision.
* `@services.forget(view, id, hash, length, slot, period)` cancels a
  pending request or closes a one-marker interval. With two or three
  markers it requires `closingSlot + period < slot`. For two it removes
  both records. For three it keeps the latest opening and closes it
  at the current slot. Only removing a request releases its reservation.
  Missing requests and premature expiration return false.

The [tiny profile](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/README.md)
uses 32 slots and the full profile uses 19,200 slots. Run
`tools/native-xllc test tests/stf/requests.xlls -O0` and repeat at
`-O3` for [request cases](../tests/stf/requests.xlls).

## Parallel invocation state

`@services.snapshot(view, storage)` freezes the current journal into
a sorted, unique index of `%StateEntry` records. Supply disjoint storage
large enough for the prior entries and peak live key count while applying
the retained changes. Duplicate prior keys or short space return `none`.
The index borrows payloads from the immutable prior and retained journal
prefix. Keep both alive and never restore across that prefix while the
index is in use.

Initialize each invocation with the same snapshot and separate writable
journal rows and byte storage. After resolving the winning invocation
for a service under §12, `@services.merge(destination, source, id)`
copies only that service's live journal changes, including deletions,
to the destination. A failed copy leaves the destination prefix intact.
Use a distinct destination and retain each source until resolution ends.

The journal records the logical service ID on every change because
key hashing cannot reliably expose a record's owner. Raw `%ServiceChange`
layouts now include this field. Allocate typed slots and initialize the
journal with `@services.init`. No wire layout changes.

Run `tools/native-xllc test tests/stf/snapshot.xlls -O0` and repeat at
`-O3` for [journal isolation cases](../tests/stf/snapshot.xlls).
