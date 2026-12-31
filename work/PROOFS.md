<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Segment proofs and work-package bundles

Use `-I rx-work=work` with the normal import roots. The proof encodings
follow [Gray Paper v0.8.1](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/work_packages_and_reports.tex),
`eq:pagedproofs` and `eq:makebundle`. The caller selects live historical
commitments and supplies the exact segment-root dictionary.

## Verifying imports

[Resolve](imports.xlls) the package references first. For each resolved
key provide one `%SegmentEvidence` containing the 4,104-byte payload and
concatenated 32-byte sibling hashes in root-to-leaf order. Omit the
count octet from this view. A singleton has an empty path.

[Proof verification](proofs.xlls) checks all occurrences in manifest
order. Call `@proofs.verify(keys, evidence, slots)` with a separate
writable slot per occurrence. Each returned `%VerifiedSegment` borrows
the root bytes and data from its inputs. Keep both alive through use.
A missing, extra, malformed or invalid proof returns `none` before
writing any descriptor. A bundle carries only a path depth, so the
verifier checks the index against the implied tree width and the
protocol limit of 3,072. The source count is needed separately when
fetching pages.

## Paged proofs

[Pages](pages.xlls) uses the [fixed-depth tree](../merkle/README.md).
Call `@pages.encode(items, page, out)` with all exported segment views
in order, a zero-based page index and a disjoint 4,104-byte destination.
Empty exports have no pages. Each page contains the upper path count,
the upper sibling hashes, the real leaf count and those leaf hashes.
Both counts fit one octet. The rest of the segment is zero.

To import from one page call `@pages.justify(count, key, data, page, out)`.
Use the segment count from the exporting report, the resolved key, the
recovered segment and its proof page. The function checks the complete
page and segment against the root, and derives the lower siblings using
the implicit zero leaves. The last page still spans 64 leaves when the
whole tree is larger than one page. Provide twelve disjoint digest
slots and discard scratch on failure. The resulting evidence borrows
the data and the populated prefix of those slots.

The [tests](../tests/work/pages.xlls) use independent Python
`hashlib.blake2b` vectors with a 32-byte digest. Segment i begins with
byte i and 4,103 zeros. Hash real leaves with the ASCII prefix `leaf`,
pad to a power of two with zero hashes, and hash pairs prefixed by
`node`. Compare the root and the digest of each entire serialized page.

```sh
tools/native-xllc test tests/work/pages.xlls -O0
tools/native-xllc test tests/work/pages.xlls -O3
```

## Canonical audit bundles

[Bundle assembly](bundle.xlls) implements `eq:makebundle`. Call
`@bundle.encode(wire, lookup, xts, evidence, space, dst)` with the exact
package bytes and lookup pairs. Supply the external payloads and segment
evidence in two flat lists in item order then manifest order. The
function verifies each payload length and BLAKE2b-256 digest, resolves
the complete dictionary and verifies all segment justifications. It
writes the package bytes, all external payloads, all imported segments
and finally all justifications. Only the paths have a count prefix.
The result borrows the populated prefix of the disjoint destination.
Discard partial writes on failure.

Call `@bundle.read(bundle, lookup, space)` with the exact unpadded bytes.
The return value exposes the original package prefix as `wire`, its
decoded `package`, the ordered `extrinsics` and verified `imports`.
It rejects missing and trailing bytes, noncanonical counts, digest
mismatches and unverified imports. There is no erasure padding here.

Provide separate writable `%BundleSpace` slices. Both operations need
one work-item slot per item, plus one resolved key and one verified
descriptor per import. Decoding also needs a byte-view slot per
extrinsic and an evidence slot per import. The maxima are 16 items,
128 extrinsics and 3,072 imports. Keep the decoding workspace, lookup
and input bytes live and unchanged while using the result.

The [mixed-manifest test](../tests/work/bundle.xlls) uses two items
with direct and package-hash imports. Independent Python BLAKE2b-256
vectors bind the two hashes of external payloads, the prefixed two-leaf
tree and the complete 8,739-byte encoding. Its first segment begins
with 01 and is followed by the all-zero segment. The two paths therefore
carry the left and right leaf digests in that order.

```sh
tools/native-xllc test tests/work/bundle.xlls -O0
tools/native-xllc test tests/work/bundle.xlls -O3
```

## Assigned shard coordinates

Use `@distribution.index(cfg, validators, core, validator)` in
`rx-work:layout` with the original report population, accepted core
and authenticated position in the original ordered roster. It applies
[JAMNP-S shard assignment](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L506-L521)
using the recovery threshold from `@erasure.originals`. For example,
validator zero on core one receives shard 3 of 6 or 342 of 1023.

Use the result for `@distribution.audit`, `@distribution.segment`,
`@recovery.audit.proof` and `@recovery.row.proof`. Keep the row
coordinate separate for exports and proof pages. The erasure root
commits to columns in shard order regardless of who receives them.
Threshold recovery uses distinct authenticated shard indices. The
original validator position still identifies the signer. Deriving an
index alone cannot establish roster membership.
