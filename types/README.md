<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# JAM wire fields

See [state serialization](STATE.md) for the 31-byte state key constructors.

Import the types and operations you need from `<rx-types:primitive>`.
The [Gray Paper v0.8.1 serialization rules](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex)
specify the encoding in each enclosing object.

| Type | Operations | Field and validation |
| --- | --- | --- |
| `%Hash` | `@hash.read`, `@hash.write` | Exactly 32 octets in order, without a prefix. Any contents are valid. |
| `%TimeSlot` | `@slot.read`, `@slot.write` | Header time slot, unsigned four-byte little-endian integer. |
| `%ServiceId` | `@service.read`, `@service.write` | Work item service index, unsigned four-byte little-endian integer. |
| `%CoreIndex` | `@report.core.read`, `@report.core.write` | Work report core, canonical general natural strictly below the supplied core count. |

Pass a reader or writer first, then the configured core count for work
report cores, then the typed value for writes. The count is an unsigned
64-bit argument. Zero admits no cores. Other uses of a core index may
specify a different encoding. Numeric results own their `value`. Checking
time progression, account existence and core assignments belongs to callers.

The caller supplies live buffers. A hash's `bytes` view borrows the input.
Keep the source alive and unchanged while using the view. Writes check
the view length and allow overlap. Primitive hash views need no hash
implementation. State record keys use Blake2b-256.
Success consumes one field and leaves trailing bytes available. A failed
read returns `none` and a failed write returns `false`. Both preserve
the cursor and all destination bytes.

Run the standalone examples from the repository root after `make setup`.

```sh
tools/native-xllc test tests/types -O3
```

## Chain parameters and state-dependent bounds

Import `%Config`, `@config.full` and `@config.tiny` from `<rx-types:config>`.
Choose the profile explicitly. The fields below are unsigned 32-bit counts.

| Source | `cores` | `epoch` (slots) | `maxTickets` (submissions per block) |
| --- | ---: | ---: | ---: |
| [Full, Gray Paper v0.8.1 definitions](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/definitions.tex#L261-L272) | 341 | 600 | 16 |
| [Tiny, v0.8.1 fixture parameters](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/README.md#tiny) | 2 | 12 | 3 |

The next three fields are unsigned 64-bit gas ceilings per incoming
work report. Use the constructors above when building a profile. Code
that constructs a raw `%Config` must initialize these appended fields.

| Profile | `reportAuthGas` | `reportRefineGas` | `reportAccGas` |
| --- | ---: | ---: | ---: |
| [Full, Gray Paper v0.8.1 definitions](../vendor/graypaper/text/definitions.tex) | 235,000,000 | 23,500,000,000 | 47,000,000 |
| [Tiny, pinned Reports fixtures](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/reports/tiny) | 50,000,000 | 1,000,000,000 | 10,000,000 |

The tiny README specifies the refinement ceiling. The tiny authorization
and accumulation ceilings are inferred from accepted and rejected fixture
pairs. `big_bundle_high_auth_gas` accepts 50,000,000 and `too_high_auth_gas`
rejects 50,000,001. `high_work_report_gas` accepts a report with 10,000,000
and `too_high_work_report_gas` rejects one with 10,000,029. The tiny
20,000,000 block budget covers two cores. These fixture parameters are
separate from the full Gray Paper constants.

The appended `blockAccGas` (unsigned 64-bit gas) and `expungePeriod`
(unsigned 32-bit slots) must also be initialized in raw configurations.
The full profile uses 16,450,000,000 gas and 19,200 slots. The
[pinned tiny profile](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/README.md)
uses 20,000,000 gas and 32 slots. These fields supply the block gas floor
for §12 and the strict expiration delay for Appendix B `forget`.
The raw configuration layout changes. Wire encodings remain unchanged.

Both profiles apply [v0.8.1 Safrole](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/safrole.tex#L299-L319).
The [validator count rule](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/safrole.tex#L94-L102)
allows multiples of three from 6 through three times the core count.
Use `@config.validators(config, count)` to check a set size.

Pass the **post-transition pending validator count** to
`@config.entries(config, pending)`. The exclusive submission index bound is
`ceil(2 * epoch / pending)`. An invalid count or zero epoch returns `none`.
Use `@config.entry.valid(config, pending, index)` on an already decoded
unsigned byte. It returns false for invalid parameters or an out-of-range index.
With six pending validators the tiny bound is 4, so index 3 is valid.
The fixture README lists a static tickets-per-validator value of 3. The dynamic bound above governs submissions.
The independent block limit applies during submission slots. After the
submission window closes the sequence must be empty. Callers check that
window and the block count separately.

## Validator keys and signatures

`<rx-types:keys>` follows the [Safrole validator layout](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/safrole.tex#L106-L112)
and [signature widths](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/notation.tex#L163-L171).
Append `.read` or `.write` to each operation below.

| Type | Operation | Octets |
| --- | --- | ---: |
| `%BandersnatchKey` | `@bander.key` | 32 |
| `%Ed25519Key` | `@ed.key` | 32 |
| `%BlsKey` | `@bls.key` | 144 |
| `%ValidatorKey` | `@validator.key` | 336 |
| `%BandersnatchSignature` | `@bander.signature` | 96 |
| `%Ed25519Signature` | `@ed.signature` | 64 |

A validator key contains `bander`, `ed` and `bls` in that order, then
128 octets of opaque `metadata`. Each individual key and signature has a
borrowed `bytes` field. Keep the underlying storage live and unchanged.
Only lengths are checked. Cryptographic validity is outside this codec.

Writers allow overlap. The tuple writer stages 336 bytes locally before
copying to caller storage. Truncation or a malformed component leaves
the cursor and destination unchanged, with the same failure results as
the primitive operations.

## Ticket wire forms

`<rx-types:tickets>` implements two distinct Appendix C fields.

| Type and operations | Wire order |
| --- | --- |
| [Stored ticket](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L282-L285) `%Ticket`, `@ticket.read`, `@ticket.write` | 32-octet hash `id`, then one `entry` byte |
| [Submission](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L142-L146) `%Submission`, `@submission.read`, `@submission.write` | One `entry` byte, then a 784-octet `%RingProof` in `proof` |

Both accept every unsigned entry byte. Check a new submission with
`@config.entry.valid` against the post-transition pending count.
A submission is one element of the tickets extrinsic. Its enclosing
sequence supplies the length discriminator and enforces the block limit.

The identifier and `proof/bytes` borrow the input. Keep it live and unchanged
until the last use. Proof bytes are opaque and unverified. Writes allow
overlap. A short buffer or incorrect view length leaves the cursor and
output unchanged and returns `none` on read or `false` on write.

## Work item manifest references

Import `%ImportRef` and `%ExtrinsicRef` from `<rx-types:manifest>`.
Each operation consumes a single reference. The enclosing work item
supplies the sequence counts and the package enforces aggregate limits.

- `@import.ref.read` and `@import.ref.write` pair a 32-byte hash with a
  [two-byte little-endian suffix](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L319-L325).
  The low 15 bits are `index`. Bit 15 is `package`, true for an exporting
  package hash and false for a segment root. Writes reject indices above 32767.
- `@extrinsic.ref.read` and `@extrinsic.ref.write` pair a 32-byte hash
  with the [four-byte little-endian length](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L267-L280)
  of the external payload. The payload itself is absent.

Both borrow the hash bytes. Keep input alive and unchanged through the
last use. Writes allow overlap. Failure preserves the cursor and destination
and returns `none` on read or `false` on write.

## Work items

`<rx-types:item>` provides `%WorkItem`, `@item.read(reader)` and
`@item.write(writer, item, scratch)`. Follow the
[Appendix C order](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L267-L280).
The service index, refinement and accumulation gas and export count are
unsigned values. The code hash, payload and both manifest ranges borrow
the input. Keep it alive and unchanged through the last use.

The `imports` and `extrinsics` fields hold the concatenated references
without their sequence counts. Use a reader over each view with the
reference operations above. Writers reject partial elements. All complete
reference bit patterns have a wire interpretation.

The [package budgets](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/work_packages_and_reports.tex#L92-L135)
bound individual fields too. One item can use at most 3,072 imports,
3,072 exports, 128 extrinsics, 13,791,360 payload bytes, 23,500,000,000
refinement gas and 47,000,000 accumulation gas. Checking combined input
costs, unique package dependencies and totals across items requires the
enclosing package.

Supply a writable scratch slice large enough for the encoded item,
disjoint from all input and destination storage. Reads return `none` and
writes return `false` on failure, preserving the cursor and destination.
Scratch contents are unspecified. For a larger composite, `@item.stage`
appends directly to a disposable scratch writer and may leave a partial
prefix on failure. Discard that writer on failure.

## Refinement contexts

`<rx-types:context>` provides `%Context`, `@context.read(reader)` and
`@context.write(writer, context)`. The [anchor and lookup fields](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L202-L211)
occupy 168 bytes. The remaining field is a variable set with up to
[eight dependencies](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L49-L69).
The count is followed by concatenated hashes in strictly increasing
unsigned lexicographic byte order. `@hash.less` compares two complete hashes.
Duplicate and descending prerequisites are rejected without sorting.

Hashes and the unprefixed `prerequisites` range borrow the input.
Keep the source alive and unchanged. Writes stage at most 425 bytes
locally and allow overlap. Failure preserves the cursor and output and
returns `none` on read or `false` on write. Checking anchors against chain
history and combining prerequisites with other dependencies are separate
from decoding a context.

## Work packages

`<rx-types:package>` exposes `%WorkPackage`, `@package.read(reader, slots)`
and `@package.write(writer, package, scratch)`. [Appendix C](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L258-L266)
puts the authorization host and code hash first, then the context, token,
configuration and one to sixteen work items.

Supply a mutable slice of work item slots disjoint from the input.
A successful read borrows the populated slots and input bytes. Keep both
live until their last use. Writes use a caller-provided byte slice large
enough for the complete encoding and disjoint from all sources and output.
A failed read returns `none` and a failed write returns `false`. Cursors
and final output are unchanged. Slots and scratch may contain partial data.

The [package bounds](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/work_packages_and_reports.tex#L88-L136)
apply across items. Input cost includes token, configuration, payloads,
4,488 bytes per import and all declared external lengths. Distinct tagged
package hashes count once each across all items. Their count plus the
prerequisite count must fit eight slots. Untagged roots do not count.
The codec checks total imports, exports, extrinsics and both gas sums.
It cannot establish data availability, resolve references or validate
anchors against chain history.

## Work results and digests

`<rx-types:digest>` implements the [work result discriminator](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L308-L317)
and [digest order](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L222-L235).

- `@result.read` and `@result.write` operate on `%WorkResult`. Tag 0
  precedes a length-prefixed output, including an empty success.
  Tags 1 through 6 mean out of gas, panic, bad exports, oversize, BAD
  and BIG respectively. Errors must have an empty output view and
  encode only their tag.
- `@digest.read` and `@digest.write` operate on `%WorkDigest`. The
  accumulation gas allowance is eight bytes. After the result, refinement
  gas used, imports, extrinsic count, extrinsic size and exports are
  canonical general naturals. The codec bounds fields individually by
  the [report limits](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L333-L345).
  The enclosing report must check combined totals, including the 49,152-byte
  budget shared by the authorization trace and successful outputs.

Hashes and output borrow live input. Keep it unchanged during use.
Digest writes take disjoint writable scratch as the third argument.
As with work items, only `@digest.stage` can leave a partial prefix in
a disposable writer. Normal reads and writes preserve cursors and output
on failure and return `none` or `false` respectively.

## Availability specifications

`<rx-types:availability>` exposes `%Availability`,
`@availability.read(reader, config)` and
`@availability.write(writer, config, spec)`. The
[104-byte specification](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L213-L220)
pairs a package hash with a four-byte bundle length, an erasure root
with a two-byte shard count and a segment root with a two-byte segment
count. The [report limits](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L333-L345)
allow up to 13,904,950 bundle bytes and 3,072 segments. The shard count
must be a valid validator count in the chosen profile. Matching the
actual active set requires chain state.

The three hashes borrow live input. Keep it unchanged during use.
Writes stage 104 bytes locally and allow overlap. Failure preserves
cursors and output and returns `none` or `false` respectively.

## Work reports

`<rx-types:report>` provides `%WorkReport`, `@report.read(reader, config, slots)`
and `@report.write(writer, config, report, scratch)`. Provide up to 16
caller-owned digest slots disjoint from the input. The result borrows the
filled slots and live input. Keep source bytes unchanged during use.
The destination may overlap input bytes. Writable scratch must be disjoint
from the sources and destination and large enough for the complete report.
On failure, reads return `none` and writes return `false`. Cursors and
destination stay unchanged. Scratch and slots may hold partial results.
`@report.stage` appends to disposable staging storage only.

**Lookup framing.** [The report equation](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L237-L246)
marks the segment-root lookup as variable, while [dictionary encoding](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L81-L96)
already counts the pairs. Literal expansion would give two counts.
We interpret the marker as identifying the dictionary's own count.
The codec consumes and emits one count, then pairs of package hash and
segment root in strictly increasing package hash order, then the digest
count. The borrowed `lookup` excludes the count. There is no alternate
framing fallback. The [pinned v0.8.1 conformance suite](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
confirms a single count in both profiles. At zero-based offset 313 in
`codec/{tiny,full}/work_report.bin`, an empty lookup precedes two digests.
In `stf/reports/{tiny,full}/many_dependencies-1.bin`, byte 437 counts
four pairs, followed by one digest at count offset 694.

The checked reader and writer enforce the configured core range, [combined dependency and output budgets](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L32-L135)
and [incoming report limits](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L325-L346),
including agreement between total exports and the segment count.
State-dependent checks such as membership in the authorizer pool, active
validator count and service-specific gas requirements remain with callers.

For structural interoperability, use `@report.wire.read` and
`@report.wire.write` with the same arguments. These share the codec
and enforce canonical encodings, field widths and ceilings, storage,
ordered keys, the combined dependency bound and valid profile shard
counts. They retain the full individual field ceilings and skip the
profile-specific report gas, core range and aggregate digest checks.
`@report.wire.stage` is the corresponding disposable writer operation.
The standalone conformance reports encode 69 segments but their digests
export zero. Both name core 3, outside tiny's two cores. The wire methods
preserve those bytes. The checked methods reject these reports. Use
checked methods for protocol consumption.

## Headers

`<rx-types:header>` follows [the Appendix C header order](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L180-L200).
Use `@header.unsigned.read(reader, config)` or
`@header.unsigned.write(writer, config, unsigned, scratch)` for the
signing preimage. `@header.read` and `@header.write` take the corresponding
arguments for a complete `%Header` with its 96-byte seal. These are field
operations, so trailing bytes remain available to the block codec.

The epoch marker contains two hashes and a counted sequence of 64-byte
Bandersnatch and Ed25519 key pairs. Winning tickets use a fixed sequence
of 33-byte tickets with one per epoch slot. Empty keys or winners denote
absent markers. Offenders are a counted sequence of 32-byte Ed25519 keys,
bounded by the combined maximum of 16 culprits and 16 faults.
All views borrow the input, which must stay alive and unchanged.
Use disjoint writable scratch large enough for the final encoding.
Reads and writes preserve cursor and output on failure and return
`none` or `false`. A failed `@header.stage` can leave a partial prefix
in a disposable block writer.

Author indices are unsigned two-byte fields. Checking active membership,
marker timing and contents, signatures and commitments requires separate
protocol validation.

## Ticket and preimage extrinsics

`<rx-types:submissions>` follows [Appendix C](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L142-L154).
`@submissions.read(reader, config)` yields `%Submissions`. The unprefixed
`entries` view contains whole 785-byte records for `@submission.read`.
`@submissions.write(writer, config, submissions, scratch)` emits the count
and those records. Both enforce the profile's per-block maximum. Checking
the submission window, individual entry indices, proofs and order by implied
ticket identifier requires state or cryptographic operations.

`@preimages.read(reader, slots)` populates a caller slice of `%Preimage`
pairs. `@preimages.write(writer, items, scratch)` emits the sequence.
[Preimage constraints](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/accumulation.tex#L470-L475)
allow 256 pairs and 33,554,432 data bytes in total. Order is strictly
increasing by unsigned service ID and then unsigned lexicographic data.
Checking whether the service requested the data requires prior state.

Read views borrow unchanged, live input and any populated slots. Keep
slots disjoint from input and writable scratch disjoint from all sources
and destination. Failure preserves cursor and destination and returns
`none` or `false`. Slots and scratch may be partially populated. Use
`.stage` variants only with disposable writers.

## Assurances

`<rx-types:assurance>` provides `@assurances.read(reader, config, slots)`
and `@assurances.write(writer, config, items, scratch)`.
Each `%Assurance` holds a packed bit per core, an unsigned two-byte
validator index and an Ed25519 signature. Check unused high bits,
[validator order](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L149-L162)
and the maximum possible validator count for the selected profile.
The active set, availability assignments and signatures require separate
validation.

Caller slots and unchanged input back the returned views. Keep slots
separate from input. Supply disjoint writable scratch for the entire
encoding. Failure returns `none` or `false` and preserves cursors and
output. Slots, scratch and disposable `@assurances.stage` writers can
hold partial data after failure.

## Guarantees

`<rx-types:guarantee>` encodes a [counted sequence of guarantees](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/reporting_assurance.tex#L264-L285).
Use `@guarantees.wire.read(reader, config, slots, digests)` with caller
slices of `%Guarantee` and `%WorkDigest` disjoint from each other and
the input. Reports borrow consecutive portions of the digest pool.
Keep both slices and the borrowed input live and unchanged during use.
Each guarantee contains a report, a slot and two or three credentials.
Only the first `count` credential slots are used. Core indices and signer
indices must increase strictly in their respective sequences.

`@guarantees.wire.write(writer, config, items, scratch)` uses disjoint
caller scratch for the complete encoding. Failure preserves the cursor
and final output and returns `none` or `false`. Slots, scratch and
`@guarantees.wire.stage` writers may contain partial data.

These operations use the structural report codec. Protocol consumers must
also check report limits, core range, validator assignments, rotation,
signatures and state-dependent requirements separately.

## Disputes

`<rx-types:dispute>` provides `@disputes.wire.read(reader, config, slots)`
and `@disputes.wire.write(writer, config, disputes, scratch)`.
The three sequences follow [Appendix C](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L165-L178).
Each admits at most 16 elements. A `%Verdict` holds a report hash, an
unsigned four-byte epoch and a borrowed view of 67-byte judgments
(Boolean, little-endian two-byte index, 64-byte signature). A possible
quorum has size 2c + 1 for 2 ≤ c ≤ the core count. Culprits are 128-byte
records containing a report hash, Ed25519 key and signature. Faults insert
a Boolean after the hash. Views exclude count prefixes.

Preserve order in wire operations. Apply `@disputes.ordered(config, disputes)`
to check [strict ordering](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/judgments.tex#L77-L87)
by verdict target, judge index within each verdict and offender key
within each offense list. Both [v0.8.1 codec examples](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/codec)
put a target beginning with DD before one beginning with 2B. They
round-trip as wire examples and fail the ordering check. Epoch eligibility,
the actual validator set and quorum, past reports and signatures require
separate protocol checks.

Keep caller verdict slots disjoint from input and retain both unchanged
for the lifetime of the views. Supply writable scratch disjoint from the
output and sources. Failure returns `none` or `false` and preserves the
cursor and destination. Slots, scratch and `@disputes.wire.stage` writers
can contain partial results.

## Complete blocks and standalone extrinsics

`<rx-types:block>` composes the [Appendix C block](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L133-L140)
from a signed header followed by tickets, preimages, guarantees,
assurances and disputes. No extra length separates those components.

- `@block.wire.decode(bytes, config, slots)` accepts exactly one complete
  block, rejecting any trailing bytes.
- `@extrinsic.wire.read(reader, config, slots)` consumes one extrinsic
  and leaves trailing bytes available to its caller.
- `@block.wire.write(writer, config, block, scratch)` and
  `@extrinsic.wire.write(writer, config, extrinsic, scratch)` commit
  the complete encoding from one disjoint scratch buffer.

Supply a `%BlockSlots` value with mutually disjoint slices of preimages,
guarantees, work digests, assurances and verdicts. Empty components need
no slots. Reports share a digest pool in guarantee order. The populated
slots and original bytes back the decoded views. Keep both live and
unchanged. Insufficient slots or a malformed field returns `none`.
Insufficient scratch or destination capacity or an invalid field returns
`false`. Failure preserves cursors and destination bytes. Slot and scratch
contents are unspecified.

These operations preserve wire data, including the report and verdict
examples described above. They do not establish admissibility, verify
signatures or hashes, or execute a block.

The [pinned JAM codec examples](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/codec)
supply independent tiny and full binaries for both headers, each of the
five components, the combined extrinsic and the complete block.
