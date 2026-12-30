<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Refine

## Historical lookup and segment export

Gray Paper v0.8.1 Appendix B defines these calls in the Refine host
function table. They borrow sparse invocation RAM. Local failures use
the same HostError channel as Accumulate.

Call 7 reads a 32-byte hash at r8. The service in r7 defaults to the
work item service for the all-ones sentinel. The lookup uses the package
lookup time. Missing values return NONE. A hit returns its full length
and copies the requested range using r9 through r11. Gas is 1125 plus
the rounded memory term at rate 264 on the requested length.

Call 8 charges 3521 and copies at most 4104 bytes from r7, taking
the length from r8. Each segment owns its bytes and ends with zero
padding. Initialize Exports with the package-wide offset, zero count
and disjoint caller-owned slots. A successful export returns the
offset plus the previous count. The first inaccessible source byte
causes panic even at the 3072-segment limit. A valid request beyond
the limit returns FULL. A short local array returns Resources.
