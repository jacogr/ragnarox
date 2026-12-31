<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Work-package availability

[Distribution](distribution.xlls) implements the availability specifier
and `eq:zeropadding` in [Gray Paper v0.8.1](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/work_packages_and_reports.tex).
Use `-I rx-work=work` with [erasure coding](../erasure/README.md).

## Producing a distribution

Call `@distribution.build(cfg, field, validators, wire, bundle, exports, space)`.
Use an initialized erasure field, the exact encoded package, its unpadded
[verified bundle](PROOFS.md) and the ordered result of refinement. Include
the declared zero segments for failed items. The function checks the
package prefix and declared export count. It relies on bundle verification
for the external payloads, segment proofs and historical dictionary.

The returned `%Distribution` exposes the availability `spec`, computed
layout, encoded audit bytes, segment rows and shard leaves. Keep the
space object and backing buffers live and immutable while using the result.
The output hashes are embedded in the space. Discard all scratch on
failure. Provide separate writable storage disjoint from all inputs.

Call [`@distribution.layout(cfg, v, length, count)`](layout.xlls)
with the unpadded bundle length and original export count. Allocate
the following slices in `%DistributionSpace`.

| Slice | Elements | Meaning |
| --- | ---: | --- |
| `padded` | `layout.padded` | Bundle bytes rounded up to a multiple of twice the original count |
| `audit` | `layout.auditBytes` | Audit chunks in shard order |
| `segments` | `layout.segmentBytes` | Export rows followed by proof-page rows, each in shard order |
| `views` | `layout.rows` | Temporary byte views for all exports plus one page per 64 exports, rounded up |
| `pairs` | `v` | Raw 64-byte shard leaves |
| `leaves` | `v` | Views of the raw leaves |

The segment root uses the constant-depth tree over exports alone.
The erasure root uses a well-balanced tree. Each shard contributes
the BLAKE2b-256 hash of its audit chunk concatenated with the balanced
root of its column of raw segment and page chunks. Empty exports give
a zero segment root and one zero column root per shard. Only the
audit input is padded. The package hash and unpadded bundle length
retain the original boundaries.

## Evidence

Run the [distribution tests](../tests/work/distribution.xlls) at both levels.

```sh
tools/native-xllc test tests/work/distribution.xlls -O0
tools/native-xllc test tests/work/distribution.xlls -O3
```

The independent vectors use the [low-rate reference](../erasure/README.md#independent-vectors)
for each padded bundle and each 4,104-byte row. Python `hashlib.blake2b`
with a 32-byte output computes both trees. The work-package has a single
item and no side data. Its zero payloads have lengths 4, 5 and 6 on Tiny
and 0 on Full. Corresponding export counts are 0, 2, 1 and 2. Each
export consists of its one-based index byte and 4,103 zeros. The one
page, when present, contains a zero upper path count followed by the
leaf count, the prefixed leaf hashes and zero padding. Internal nodes
of the well-balanced trees split after the ceiling of half the leaves
and hash the ASCII prefix `node` followed by their two children.

One additional Tiny vector starts with a 301-byte package containing
a single manifest entry for the three ASCII bytes `xyz`. The package
hash covers 301 bytes, the reported bundle length is 304, and the
audit encoder consumes 306 bytes after padding.

## Assigned shard coordinates

Use `@distribution.index(cfg, validators, core, validator)` in
`rx-work:layout` with the original report population, accepted core
and authenticated position in the original ordered roster. It applies
[JAMNP-S shard assignment](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L506-L521)
using the recovery threshold from `@erasure.originals`. For example,
validator zero on core one receives shard 3 of 6 or 342 of 1023.

Use the result as `index` for `@distribution.audit`, `@distribution.segment`,
`@recovery.audit.proof` and `@recovery.row.proof`. Keep the row
coordinate separate for exports and proof pages. The erasure root
commits to columns in shard order regardless of who receives them.
Threshold recovery uses distinct authenticated shard indices. The
original validator position still identifies the signer. Deriving an
index alone cannot establish roster membership.

## Audit recovery

Call `@distribution.audit(dist, index, proof)` with a successful
distribution and separate `%AuditProof` storage per live result. The
returned `%AuditShard` contains an indexed audit chunk, the matching
32-byte segment column root and the shard trace. It borrows bytes
from both the distribution and the proof. Traces are top-down. A raw
sibling occupies 64 bytes and an internal sibling occupies 32.

[Recovery](recovery.xlls) takes the report's availability specifier
and independently received shards. Call
`@recovery.bundle(cfg, field, spec, shards, space)` with exactly
`layout.originals` distinct shards, in any order. Allocate that many
`%IndexedChunk` descriptors in `space.chunks` and `layout.padded` bytes
in `space.padded`. Keep both buffers disjoint from the evidence.
The operation authenticates each shard against the erasure root before
interpolation, checks padding, the package hash and the declared export
count, and returns the unpadded prefix of the recovery buffer. Discard
scratch on failure.

The received specifier supplies the bundle length. Validate the entire
reconstructed [bundle](PROOFS.md) with its lookup before use. Audit
also requires recomputing exports and comparing the resulting report.
Membership of the selected shards alone does not establish that the
whole distribution was encoded consistently.

Run `tools/native-xllc test tests/work/recovery.xlls -O0` and repeat
at `-O3` for the [parity and mutation cases](../tests/work/recovery.xlls).

## Historical import recovery

Use the exporting report's authenticated availability specifier and
validator count even if the current validator set differs. For a live
distribution call `@distribution.segment(dist, index, row, views, proof)`.
Use `layout.rows` temporary byte views and one `%SegmentProof` per
live result. The descriptor array is reusable immediately. Keep the
distribution and proof alive. A `%SegmentShard` contains the indexed
chunk, audit digest, column root and both balanced-tree paths. Raw
inner siblings occupy `layout.segmentWidth` bytes.

`@recovery.row(cfg, field, spec, row, shards, space)` authenticates a
threshold subset under both trees and recovers one 4,104-byte row.
Use the same recovery workspace as for audit with 4,104 destination
bytes. Row indices below the export count name exports. The rest name
proof pages in order.

[Import retrieval](retrieve.xlls) combines two such recoveries. Call
`@recovery.import(cfg, field, spec, key, data, page, space)` with
independently chosen threshold sets for export i and row
`spec.segments + floor(i/64)`. Supply `layout.originals` chunk slots
in `%ImportSpace`. The output borrows the segment bytes and path in the
space itself. Retain a separate space per live result. The page and
segment must match the resolved key and the historical segments root
before the evidence is usable in a bundle. Establish source eligibility
and expiry separately.

Run `tools/native-xllc test tests/work/retrieve.xlls -O0` and repeat
at `-O3` for the [historical subsets](../tests/work/retrieve.xlls).

## Interpreting recovery evidence

For an accepted report, `@recovery.authenticated` returns absence when
authentication or threshold reconstruction is incomplete. Examples include
short storage, missing or repeated indices and invalid sibling paths.
Retry with adequate storage and independently obtained shards.

Only after authenticating the complete subset and reconstructing its bytes
can this helper return a present result with `valid = false`. That result
identifies inconsistent empty commitments, nonzero padding, a malformed
package prefix, a package hash mismatch or an incorrect export count.
A valid result exposes the unpadded candidate. It still needs bundle
verification and execution.

`@offline.execute` requires the exact bytes and decoded result from a
successful `@bundle.read` and an authenticated, complete historical view.
An absent result is inconclusive. A present result with `authorized = false`
means that Is-Authorized rejected the package or returned an oversized
trace. Refine guest errors remain work results. The ordinary producer
and replay APIs keep their existing failure behavior.

## Verifying one validator's delivery

Use `@recovery.audit.proof(cfg, spec, index, shard)` and
`@recovery.row.proof(cfg, spec, index, row, shard)` from
[recovery.xlls](recovery.xlls). Supply the accepted report's availability
specifier, the independently derived shard index and the exact row
index. Both checks use the same path and width checks as reconstruction.
Audit proof admission also checks the two zero roots for empty exports.
The row check includes page rows after the original exports.

These checks establish inclusion under the erasure root. One column
cannot establish that the package reconstructs or the work is correct.
A failed check prevents a possession claim. Only authenticated threshold
recovery can establish a malformed recovered bundle.
