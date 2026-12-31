<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Storage experiment results

**Keep SQLite as the default.** The experimental native writer reduces
CPU time for optimized imports on these fixtures. It still stores a full
map per block. The biggest measured reduction in disk traffic came from
changing what we store, using periodic checkpoints and intervening
changes. The resident native reader pays for all retained history before
serving one request. The bounded reader trades additional I/O for a
smaller working set. None of these experiments authorizes signing or
a database switch.

These are local arm64 Darwin measurements under uncontrolled background
load. Timings exclude compilation. MB means 1,000,000 bytes. Use the
[design and baseline](DESIGN.md) and [native probe instructions](NATIVE.md)
to reproduce the separate experiments. The
[issue record](https://github.com/jacogr/ragnarox/issues/550) includes
the individual runs and corrections.

## What changes at each block

Eight pinned Tiny families contributed 1,000 accepted transitions,
6,809,939 signed wire bytes, 891,334,044 encoded map bytes and 10,075,235
encoded change bytes. The sorted batches contain 10,679 puts and 888
deletions. These are logical payloads before database overhead.

The immutable trie arena allocated 59,247 new cells across the transitions
and reused 426,281 references. At 160 bytes per cell the complete retained
set including genesis occupied 9,534,560 initialized cell bytes plus
10,845,704 logical borrowed value bytes across all families. The caller
reserved 83,886,080 cell bytes for each active family. That reservation
is distinct from peak initialized storage of 2,533,600 bytes per family.

| Native commitment | Full p50 / p95 µs | Incremental p50 / p95 µs |
|---|---:|---:|
| -O0 | 1,612 / 22,158 | 76 / 328 |
| -O3 | 346 / 4,808 | 23 / 78 |

Both methods checked the same expected roots. The probe checked raw paths
in the current and previous versions outside timing. It also checked
rollback with insufficient cell space on every transition. Diffing,
preparing the input, persistence and reclamation are separate costs.

## Layout and write traffic

The [historical read comparison](DESIGN.md#matched-historical-reads)
used one SQLite commit per ordinal. Each arm reopened and served the
same shuffled target order. Here the writer was optimized and native
admission ran at -O3. The amplification denominator is always the
10,075,235 logical change bytes. Process counters include journal writes
and do not measure device wear.

| Stored history | File MB | Process writes MB | Writes / changes | Ready p50 / p95 ms |
|---|---:|---:|---:|---:|
| Complete flat maps | 894.13 | 985.80 | 97.84× | 4.02 / 28.20 |
| Flat checkpoint every 32 versions | 41.87 | 129.05 | 12.81× | 3.90 / 23.02 |
| Complete grouped images | 933.65 | 1,025.82 | 101.82× | 3.54 / 18.95 |

The checkpoint reader applied 14,972 changesets and read 973.60 MB of
payloads across all targets. The complete grouped images spent most
space on external values. A model packing just the changed groups
charged 9,146,368 rounded page bytes plus 9,870,431 changed external
bytes. That model excludes durable indexes, allocation and compaction.
Its estimate cannot be compared directly to measured process writes.

The independent [CE 129 comparison](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8257557595)
checked 192 Tiny and 42 generated Full intervals at both optimization
levels. The grouped boundary paths reproduced all proof bytes. The
flat producer and verifier also encoded and checked the values.

## Matched signed imports

Each [CPU and elapsed time panel](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8257639365)
ran four isolated workers in native, SQLite, SQLite, native order.
The native arm used the resident journal. Both adapters performed the
same RXB1 imports and complete shuffled snapshot reads. Pinned Tiny
contributed 1,000 signed imports. Generated Full contributed eight
imports across two pairs of competing branches, one pair per schedule.
Full covers profile size and fork behavior on a small sample. It cannot
predict sustained validator throughput.

The table gives the range of two -O3 totals per adapter. Genesis, STF,
scratch preparation, verification by the host and reopen are excluded.
The process CPU timer includes the bridge call and wall clock reads.
Both backends request synchronous durability using different barriers.

| Workload | Import CPU s | Import elapsed s | Snapshot CPU s | Snapshot elapsed s |
|---|---:|---:|---:|---:|
| Tiny native | 4.61–4.93 | 23.08–23.55 | 2.52–2.58 | 2.54–2.60 |
| Tiny SQLite | 8.96–9.43 | 33.94–40.82 | 13.30–14.19 | 20.07–20.97 |
| Full native | 0.080–0.082 | 0.220–0.223 | 0.047 | 0.047–0.049 |
| Full SQLite | 0.139–0.151 | 0.397–0.408 | 0.092–0.101 | 0.098–0.112 |

At -O0 the import CPU ranges overlapped on both profiles. One Tiny -O0
driver was interrupted between workers. The last worker ran separately
with the same inputs. No measured worker reported a verification failure.

| -O3 arm | Files MB | Process writes MB | Peak worker RSS MB | Total reopen ms |
|---|---:|---:|---:|---:|
| Tiny native | 900.55 | 918.83 | 753–774 | 1,388–1,459 |
| Tiny SQLite | 902.92 | 1,062.73–1,062.75 | 189–195 | 3–4 |
| Full native | 23.01 | 23.14 | 97–116 | 42–43 |
| Full SQLite | 23.07 | 23.75 | 112–119 | 0.5 |

SQLite checks the schema and loads most data on demand. Native reopen
verifies the entire committed log. Peak RSS includes host buffers and
independent verification. The [corrected reader measurements](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8256990091)
exclude an earlier verifier reference cycle. The bounded reader retained
67,533 initialized bytes at the largest family and used 4,084,474 bytes
of transient replay scratch. The resident reader retained 612,938,243
bytes. [Repeated -O0 sweeps](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8257313765)
show the extra time for bounded on-demand verification.

## Operational decision

Keep the native formats experimental. Preserve the authoritative source
and the external trusted tip during offline copies. The source must stay
quiescent while the owner checks the candidate. A matching byte scan
cannot establish that the source itself was valid. A stale copy of
signing history must never be allowed to resume signing.

The [copy-out checks](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8257709984)
cover independent block and state expiry, a reader pinned to the original
descriptor, a retained audit fork and pending and complete vote records.
They require a verified snapshot of obligations. The caller still owns
reader lifetimes and old-file disposal. Light instances have independent
identities and can report unknown coverage after witness eviction.

Before considering cutover, measure sustained Full workloads, test
filesystem behavior on the deployment hosts, rehearse power interruption
and external generation recovery, and review the exact handover and
rollback procedure. The current interruption probes cover syscall
failures and process exits. No power-loss guarantee follows from them.
