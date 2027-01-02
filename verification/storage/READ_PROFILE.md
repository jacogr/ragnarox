<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Verified lookup profile (#639)

Repeated checkpoint reads dominated the largest warmed workload. Across
four traced passes, checkpoint rows accounted for 85.5–87.4% of wall time.
By operation, the fetched value digest and RXD1 checksum together took
55.0–56.6%, arena application took 29.6–30.7% and file reads took
10.5–13.4%. Row type and operation are overlapping classifications.
Neither classification establishes how much time a cache would save.

## Denominator and controls

The [driver](read_profile.py) reuses the [startup histories](../../storage/INCREMENTAL.md#matched-startup-results)
on the #679 base. The bounded adapter and acknowledged tip catalog have
different read callbacks. Missing, midpoint and lost acknowledgment use
the same catalog callback once admitted. Each history ran bounded control,
bounded traced, tip control, tip traced, then the reverse order. Each
process performed the original first request and seeded shuffle with a
fresh path per lookup. The comparison below excludes the first request,
admission, path allocation and the external oracle. It includes reset,
the full path, ordered view and range checks, Python iteration and calls
across the native boundary.

All 48 readers matched on the accepted sequence, row counts, edit counts,
record bytes, high water marks and capacities within each history. Each
worker compared every signed wire, ordered map and reconstructed trie root
to the independent capture. The parent checked the same journal inode,
exact tip and independent log digest before and after each reader. These
scans warm the OS page cache shared by the fresh processes. Transfer time
includes copying into the pinned destination. It cannot establish physical
disk service time.

Remaining pass wall milliseconds follow. Each pair is in execution order.
Tiny counts are unique versions. Each Full history has five versions.

| History | Remaining requests | Row fetches | Bounded control | Bounded traced | Tip control | Tip traced |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tiny 79 | 78 | 317 | 54.82 / 52.92 | 58.28 / 57.57 | 153.31 / 52.62 | 77.24 / 54.59 |
| Tiny 255 | 254 | 1,141 | 453.72 / 434.44 | 437.88 / 429.76 | 430.40 / 429.06 | 442.00 / 459.25 |
| Tiny 799 | 798 | 3,557 | 2,094.80 / 2,539.97 | 2,018.37 / 2,293.23 | 2,097.86 / 2,419.56 | 2,186.38 / 2,517.94 |
| Tiny 999 | 998 | 4,465 | 4,178.15 / 4,382.12 | 4,352.68 / 4,216.25 | 4,310.12 / 4,429.29 | 4,397.23 / 4,260.86 |
| Full fallback | 4 | 8 | 37.30 / 40.38 | 38.29 / 37.26 | 38.95 / 37.64 | 36.26 / 37.37 |
| Full ticket | 4 | 8 | 40.90 / 38.00 | 40.42 / 36.99 | 37.25 / 36.72 | 37.76 / 36.88 |

At 999 versions the first lookup fetched eight rows and took 0.73–0.81 ms
in controls and 0.75–7.76 ms traced. The remaining 998 requests fetched
937,645,573 record bytes and applied 184,616 edits. Of those fetches,
998 checkpoint rows contributed 873,688,054 bytes. The other 3,467 rows
were deltas. Separately, 3,467 fetches were ancestors and 998 were the
requested target. Counting by signed hash from the start of the entire
pass, 3,474 remaining fetches revisited a key (809,015,311 bytes) and
991 visited a key for the first time. A first visit can be an ancestor.
Equal-root siblings keep their separate signed identities.

## Where the 998 lookups spent time

Each column below is the range of two traced passes, in wall milliseconds.
The recorder brackets calls with monotonic timestamps. The decoder charges
each interval to the innermost active span. The row and apply residuals
exclude all child intervals. The host residual includes unmarked wrapper
work, Python and timer overhead. Exclusive intervals plus host residual
reconcile exactly to the outer timer before rounding.

| Exclusive span | Bounded | Tip catalog |
| --- | ---: | ---: |
| Path reset | 0.19–0.23 | 0.18–0.21 |
| Key search | 4.22–4.29 | 4.25–4.51 |
| Seek | 4.54–4.74 | 4.45–4.83 |
| File read into caller buffer | 444.24–580.81 | 497.15–588.81 |
| Backend value digest | 1,194.99–1,195.07 | 1,195.08–1,209.96 |
| RXD1 checksum and framing | 1,192.09–1,197.56 | 1,190.00–1,207.79 |
| Signed wire digest | 37.18–37.38 | 37.20–37.62 |
| Arena edits, node hashes and root check | 1,290.99–1,294.77 | 1,293.69–1,300.96 |
| Remaining apply including decode and links | 4.25–4.42 | 4.07–4.30 |
| Remaining row work including transaction | 1.89–1.94 | 1.74–1.76 |
| Ordered view and range checks | 5.27–5.32 | 5.21–5.40 |
| Host residual | 30.61–31.94 | 27.84–31.07 |

Inclusive row time was 4,178.805–4,360.544 ms across the four traces.
It contains 2,524.965–2,550.668 ms of inclusive RXD1 application, including
the checksum, wire hash and arena. Do not add these inclusive figures to
the table. The catalog value span includes digest comparison. The bounded
adapter compares the digest in its row residual.

Outside the lookup timer, capture loading and input checking took
1.54–1.99 s per remaining traced pass. The independent map, wire and trie
comparison took another 3.40–3.51 s. Initial PathBuffer allocation and
initialization took 2.11–43.27 ms across the eight largest workers.
The common 14,363,546-byte capacity included a 10,485,760-byte table for
65,536 cells. The peak was 2,191 cells including the sentinel. Reset
initializes only that sentinel. Record storage reached its 3,837,778-byte
capacity. Edit and output arrays each peaked at 383 entries. These
capacities exclude observer storage and process overhead.

## Measurement uncertainty and reproduction

Both images used the same XLLC expansion and Clang -O3 on Darwin arm64.
The scratch copy adds markers at 14 typed call sites and the successful
view boundary. Both images include the recorder. Only the traced image
calls it inside lookups. The [recorder](read_profile.xlls) stores events
in fixed memory. Overflow, clock failure, unexpected call shapes, missing
or unbalanced spans and inconsistent counts invalidate the comparison.

Each worker sampled 199 adjacent marker intervals outside the lookup
timer. All medians were zero, with p95 zero in 47 workers and 1 µs in
one. Observed native durations fell on microsecond boundaries. A zero
interval does not imply free instrumentation. Treat very short spans as
coarse aggregates. Traced minus control at 999 versions was +174.53 and
−165.87 ms bounded, +87.12 and −168.43 ms at the tip. Variation changed
the sign in both pairs. There is no stable overhead estimate to subtract.
The 153.31 ms Tiny 79 control is retained. Two observations cannot
establish tail behavior.

The original study linked the pinned SQLite object. Current preparation
builds both images from one native-only expansion. Use the same
[signed captures](../../storage/INCREMENTAL.md) and compiler as the startup
study. Run preparation separately in a fresh image directory.
The final command is the measured panel.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/test_read_profile.py
python3 -B verification/storage/read_profile.py build/incremental-tiny \
  --images build/read-profile/images --prepare
python3 -B verification/storage/read_profile.py build/incremental-tiny \
  --images build/read-profile/images --full build/incremental-full
```
