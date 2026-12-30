<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline work-report computation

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
