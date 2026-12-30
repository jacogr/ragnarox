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
