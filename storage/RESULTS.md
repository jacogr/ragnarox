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

Each [CPU and elapsed time panel](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8262892766)
ran four isolated workers in native, SQLite, SQLite, native order.
The native arm used the resident journal. Both adapters performed the
same RXB1 imports and complete shuffled snapshot reads. Pinned Tiny
contributed 1,000 signed imports. Generated Full contributed eight
imports across two pairs of competing branches, one pair per schedule.
Full covers profile size and fork behavior on a small sample. It cannot
predict sustained validator throughput.

The table gives the range of two totals per adapter and level. Genesis, STF,
scratch preparation, verification by the host and reopen are excluded.
The process CPU timer includes the bridge call and wall clock reads.
Both backends request synchronous durability using different barriers.

| Workload | Import CPU s | Import elapsed s | Snapshot CPU s | Snapshot elapsed s |
|---|---:|---:|---:|---:|
| Tiny native -O3 | 4.740–4.849 | 23.588–26.004 | 2.515–2.729 | 2.574–3.200 |
| Tiny SQLite -O3 | 8.264–8.929 | 29.954–32.794 | 12.147–13.417 | 13.241–18.286 |
| Tiny native -O0 | 17.188–18.168 | 39.862–46.888 | 11.115–11.231 | 12.512–12.616 |
| Tiny SQLite -O0 | 17.807–18.538 | 46.197–53.460 | 22.032–22.132 | 30.382–32.055 |
| Full native -O3 | 0.080–0.083 | 0.225–0.249 | 0.047 | 0.048 |
| Full SQLite -O3 | 0.134–0.141 | 0.388–0.399 | 0.096–0.097 | 0.106–0.108 |
| Full native -O0 | 0.331–0.349 | 0.487–0.591 | 0.214–0.217 | 0.219–0.224 |
| Full SQLite -O0 | 0.311–0.334 | 0.627–0.708 | 0.257–0.270 | 0.275–0.348 |

At -O0 the import CPU ranges overlapped on both profiles. At -O3 the
resident journal used less CPU for import and snapshot reads, but its
Tiny workers had substantially higher peak RSS and reopen latency.

| -O3 arm | Files MB | Process writes MB | Peak worker RSS MB | Total reopen ms |
|---|---:|---:|---:|---:|
| Tiny native | 900.55 | 918.90–919.06 | 796.3–803.9 | 1436.67–1477.53 |
| Tiny SQLite | 902.92 | 1061.68–1062.51 | 207.9–209.4 | 2.18–2.51 |
| Full native | 23.01 | 23.14 | 100.5–103.1 | 41.60–66.17 |
| Full SQLite | 23.07 | 23.75 | 115.9–116.5 | 0.54–0.62 |

SQLite checks the schema and loads most data on demand. Native reopen
verifies the entire committed log. Peak RSS includes host buffers and
independent verification. The [corrected reader measurements](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8256990091)
exclude an earlier verifier reference cycle. The bounded reader retained
67,533 initialized bytes at the largest family and used 4,084,474 bytes
of transient replay scratch. The resident reader retained 612,938,243
bytes. [Repeated -O0 sweeps](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8257313765)
show the extra time for bounded on-demand verification.

## Measurements on the reviewed adapters

The [merged -O3 panel](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8260025084)
and [merged -O0 panel](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8260278383)
repeated the 1,000 Tiny imports and snapshot reads on #607. These runs
recorded wall time without the process CPU counters used above.

| Level and adapter | Import elapsed s | Snapshot elapsed s | Total reopen s |
|---|---:|---:|---:|
| -O0 native | 35.60–38.50 | 11.05–11.90 | 5.36–6.02 |
| -O0 SQLite | 37.05–42.72 | 22.61–22.79 | 0.002 |
| -O3 native | 23.32–23.74 | 2.46–2.50 | 1.43–1.47 |
| -O3 SQLite | 27.66–29.30 | 13.26–13.82 | 0.002–0.003 |

The [bounded replay comparison](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8260664276)
included the eight genesis snapshots. In one -O3 sweep, eight opens
and 1,008 first reads took 7.18 s bounded and 4.19 s resident. The
largest retained index used 67,533 initialized bytes. Peak replay
scratch added 4,084,474 bytes. Those figures exclude the host, output
buffers and filesystem cache.

### Split block and state reads

The [split adapter profile](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8262359707)
attributed 19.1–19.9% of snapshot CPU time to repeated payload checks.
The [matched experiment](https://github.com/jacogr/ragnarox/issues/550#issuecomment-8262558432)
then measured reconstruction with one check per payload and the original
RXB1 checksum. Independent single-payload reads still check the expected
digest. Each arm reopened the same logs and visited all snapshots in
reverse order, including genesis. The two runs per arm used opposite
orders. The table gives mean totals for one sweep in seconds.

| Profile and level | Thread CPU before | Thread CPU after | Elapsed before | Elapsed after |
|---|---:|---:|---:|---:|
| 1,008 Tiny -O0 | 26.656 | 21.544 | 27.363 | 22.313 |
| 1,008 Tiny -O3 | 6.191 | 4.815 | 6.850 | 4.871 |
| 10 Full -O0 | 0.711 | 0.531 | 0.870 | 0.536 |
| 10 Full -O3 | 0.152 | 0.117 | 0.163 | 0.117 |

These measurements isolate the snapshot call. The Full panel is small
and elapsed time depends on concurrent load. Neither panel measures
validator throughput.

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
