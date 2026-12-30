<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline work-report computation

See [segment proofs](PROOFS.md) for proof verification and page retrieval.

## Resolving import manifests

Use `@imports.resolve(package, lookup, slots)` from `<rx-work:imports>`
with a decoded work-package. The lookup is the uncounted sequence of
64-byte package-hash and segment-root pairs used by `%WorkReport`.
Provide one writable `%SegmentKey` slot per import occurrence.

The [Gray Paper computation rule](../vendor/graypaper/text/work_packages_and_reports.tex)
requires exactly the distinct package hashes named by tagged import
references. Keys must be in strictly increasing byte order. Direct
segment roots bypass the dictionary. A package can export at most
3072 segments, so the largest possible segment index is 3071.

The returned slice borrows the populated prefix of slots. It follows
work-item order and then manifest order, preserving repeated imports.
Roots borrow either the package wire or the lookup. Keep those inputs
immutable and disjoint from scratch. On failure discard any partially
written slots. Empty inputs need no slots.

Resolution identifies the requested segments. The proof verifier must
check each segment against its resolved root and index and supply one
`%VerifiedSegment` per occurrence in that order. The guarantor must
establish the correspondence of package hashes to segment roots.

## Computing item digests and exports

Use `@work.compute(request, services, scratch, outputs)` from
`<rx-work:compute>` with the canonical package bytes, selected configuration
and core, a historical service view and the lookup described above.
Supply verified imports and extrinsic blobs in flattened manifest order.
Refine checks the lengths and hashes of the extrinsics.

Provide one key and one data descriptor per import in `%WorkScratch`.
Initialize its Is-Authorized and Refine workspaces as defined in
[isauthorized.xlls](../stf/isauthorized.xlls) and [refine.xlls](../stf/refine.xlls). Their page and return buffers
can be reused between calls. Refine needs room for the guest's actual
exports even when they exceed the declaration.

Keep `%WorkOutputs` stationary. Give it a variable buffer for the trace
and accepted outputs (up to 49152 bytes) and one segment slot per declared
export. Both buffers must be disjoint from each other, guest scratch and
input storage. On success use the first `count` digests and `exported`
segments. The package view borrows the wire and authorization scratch.
Digest code hashes borrow the wire. Trace and result bytes, payload hashes
and exports remain valid until the output workspace is reused.

An authorization error or invalid input prevents report construction.
Discard partial results on failure. A Refine guest error, oversized output
or mismatched export count yields an item error with its gas charge and
zero segments filling its declared span. Only successful outputs consume
the remaining variable budget.

## Assembling the canonical report

Pass the original request, successful computation, retained outputs and
matching availability specifier to `@work.assemble` in
`<rx-work:assemble>`. Use the same execution for all four inputs. This
serialization step checks the package hash and export count. It relies on
the distribution step for the erasure and segment commitments.

Provide a separate disposable byte buffer for the encoded report.
The authorizer hash streams the code hash and configuration directly.
The returned bytes borrow this buffer. Discard its contents on failure.

See [work-package availability](AVAILABILITY.md) for distribution and commitments.

## Producing and replaying reports offline

Use `<rx-work:offline>` with a historical service view and an erasure field
initialized by `@erasure.init`. Supply the profile, expected core, validator
count and independently established lookup in `%OfflineContext`. The caller
selects the state appropriate to the package's lookup anchor and verifies
the correspondence between package hashes and segment roots.

1. Call `@offline.produce` with canonical package bytes, flattened extrinsics,
   segment evidence, a writable bundle buffer and a fresh `%OfflineSpace`.
   The returned `wire` holds the canonical report. Its `distribution` serves
   authenticated columns through `@distribution.audit`.
2. Transfer the report and exactly `@erasure.originals(validators)` distinct
   audit shards. Preserve each index, chunk, segment commitment and ordered
   proof path including raw siblings. The producer's views borrow storage,
   so copy the bytes before reusing that storage.
3. Give `@offline.replay` the expected context, initialized field, historical
   state, received report and shards, recovery storage and a separate
   `%OfflineSpace`. It authenticates and recovers the bundle, verifies the
   manifests and proofs, executes both guest stages, rebuilds availability
   and compares every report byte. No producer execution data is required.

Size the bundle, guest and output buffers as described above and the
distribution and recovery buffers using [the layout](AVAILABILITY.md).
Keep the received bytes, recovery buffer, execution storage and rebuilt
report disjoint. A short workspace also causes failure. Discard partial
outputs and retry with sufficient capacity before drawing conclusions
about the received data.

The [offline test](../tests/work/offline.xlls) runs two items with a tagged
import, an extrinsic and an export. It repeats with the first guest out
of gas, erases the producer workspace and uses parity shards alone.
After setup, run Tiny (3 of 6 validators) from the repository root.

```sh
tools/native-xllc test tests/work/offline.xlls -O0
tools/native-xllc test tests/work/offline.xlls -O3
```

On master, run Full (342 of 1023 validators) separately.

```sh
tools/native-xllc test tests/work/offline.xlls -Dwork_full -O0
tools/native-xllc test tests/work/offline.xlls -Dwork_full -O3
```
