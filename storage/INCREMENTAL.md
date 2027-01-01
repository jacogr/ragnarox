<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Experimental checkpoint recovery (#639)

SQLite remains authoritative. This experiment runs in new, private full-state
stores on the existing SQLite and resident journal adapters. No node opens
these stores. It publishes one immutable state version per transaction.
Head selection, finality, signing, light storage and reclamation stay outside
the experiment.

## Trust and lifetime

The caller retains the verified history. For each accepted version it supplies
the signed header hash, exact posterior root, BLAKE2b-256 digest of the complete
wire and checkpoint distance. These inputs are independent of the database.
They must come from the same verified transition. The experiment neither
derives a trusted catalog from a damaged store nor validates signatures.
The benchmark uses the [signed STF capture](../verification/storage/admission.py)
and rechecks each captured input's length and SHA-256 before use. Genesis uses
the original header as its wire.

Use the 32-byte header hash as the immutable key. RXD1 values contain the
four magic bytes, one byte of checkpoint distance, the 32-byte root, a
length-prefixed wire and a counted sequence of strictly increasing edits.
Each edit contains a 31-byte key and a natural number. Zero deletes an
existing key. A positive tag encodes one plus the number of value bytes
that follow, so an empty put survives. All counts and lengths use canonical
Appendix C naturals. A final BLAKE2b-256 checksum covers the preceding bytes.
This local format interleaves the measured puts and deletes in one sorted
stream for [arena application](arena.xlls).

Start a private path with a distance-zero record. It must reconstruct the
entire map from the empty trie. Each successor must advance the distance by
one and name the prior signed hash and root in its wire. The adapter checks
every intermediate root, including the requested version, before advancing
the cursor. A branch switch restores the actual parent path. A new checkpoint
can stand alone. The verified history supplies its ancestry. The resolver
needs at most eight records per read. Old versions remain addressable by
replaying their own paths.

Keep cells, edit scratch, output rows and each input or destination buffer
disjoint. Pin the path's record bytes until the last view is released.
Release all aliases before resetting or reusing the cells. On any failure
discard new scratch. After uncertain publication reopen and reconcile
against the accepted target before retrying. The benchmark allocates 65,536
cells per path, plus the largest path's record bytes, largest edit batch and
largest output map per family. Capacity exhaustion fails the operation.
The resident backend still retains the complete log and its index. The host
also keeps a per-version manifest and stages input files.

## Matched sample

One local arm64 Darwin run with xllc 0.0.261231.1152-b8990ce at -O3 used
the existing #550 captures. The Tiny sample includes 1,000 transitions
plus eight anchors. Full includes two anchors and eight transitions across
the ticket and fallback forks. Each family has two children of genesis
and two different versions at slot 3 in the Full sample. Stride 1 uses the
same RXD1 verifier with a full map each time. Stride 8 stores up to seven
changes after each checkpoint. The two Full paths have only two changes each.

| Workload | Adapter | Stride | Files MB | OS writes MB | Peak RSS MB | Put CPU ms | Read CPU ms |
|---|---|---:|---:|---:|---:|---:|---:|
| Tiny | SQLite | 1 | 902.16 | 990.60 | 187.0 | 8699 | 5247 |
| Tiny | SQLite | 8 | 132.15 | 222.31 | 190.6 | 2630 | 5605 |
| Tiny | Resident | 1 | 899.64 | 918.27 | 764.7 | 5067 | 2817 |
| Tiny | Resident | 8 | 130.10 | 148.31 | 254.5 | 1783 | 2634 |
| Full | SQLite | 1 | 23.05 | 23.68 | 118.5 | 156.5 | 97.3 |
| Full | SQLite | 8 | 4.87 | 5.35 | 112.4 | 59.9 | 89.5 |
| Full | Resident | 1 | 23.00 | 23.16 | 122.7 | 106.9 | 59.7 |
| Full | Resident | 8 | 4.84 | 4.97 | 120.1 | 40.6 | 60.0 |

| Workload | Adapter | Stride | Total put ms | Total read ms | Put p95 ms | Read p95 ms | Slowest first read ms |
|---|---|---:|---:|---:|---:|---:|---:|
| Tiny | SQLite | 1 | 41655 | 6766 | 112.79 | 24.09 | 24.54 |
| Tiny | SQLite | 8 | 26853 | 8009 | 62.52 | 25.64 | 17.17 |
| Tiny | Resident | 1 | 31117 | 3404 | 60.20 | 12.38 | 897.73 |
| Tiny | Resident | 8 | 28668 | 2774 | 84.14 | 10.00 | 134.81 |
| Full | SQLite | 1 | 621 | 139 | 135.77 | 26.25 | 32.40 |
| Full | SQLite | 8 | 255 | 103 | 45.35 | 14.05 | 14.42 |
| Full | Resident | 1 | 355 | 60 | 52.58 | 6.13 | 27.28 |
| Full | Resident | 8 | 217 | 61 | 30.94 | 6.94 | 18.21 |

Each arm used a fresh process. Wall and process CPU totals include anchors.
The p95 values use nearest rank over logical operations. A put includes
copying a prepared RXD1 record into pinned storage, checking its framing,
wire digest and root, inserting the row and finishing the transaction.
It includes restoring a competing parent when necessary. Stride 8 restored
genesis once per Full family during writes. Fixture preparation, diffing,
encoding, staging file reads, scratch allocation, open and close are outside
the operation timers.

Each shuffled read starts with a reset, reads one checkpoint and follows
the signed parent path forward to the target. Each row has its own read
transaction and native verification. The timer includes ordered view
materialization and range probes. The independent Python trie, sorted map
and exact wire comparisons run after every read outside timing.

| Workload | Stride | Logical reads | Checkpoint reads | Change reads | Total row reads |
|---|---:|---:|---:|---:|---:|
| Tiny | 1 | 1,008 | 1,008 | 0 | 1,008 |
| Tiny | 8 | 1,008 | 1,008 | 3,476 | 4,484 |
| Full | 1 | 10 | 10 | 0 | 10 |
| Full | 8 | 10 | 10 | 12 | 22 |

The first read adds adapter reopen to the first shuffled lookup in each
family. The table gives the slowest of eight Tiny or two Full first reads.
The runs did not flush the filesystem cache. All MB figures use 1,000,000 bytes.
Files sum logical lengths under each store after writer close. OS writes
use the process disk-write counter from store creation through writer close
and can include delayed writes. Peak RSS covers the whole worker, including
host preparation, verification, the adapter and replay scratch.

Stride 8 reduced file bytes in every arm. Tiny SQLite spent more time on
shuffled reads and the Tiny resident writer had a higher p95. The largest
Tiny stride-8 path used 2,191 cells and at most 3,837,778 record bytes.
These are single observations under concurrent machine load. Full has
only ten samples per arm. Sustained Full traffic, retention pressure,
device failure, trusted catalog recovery and end-to-end admission costs
remain open before any deployment decision.

## Reproduce

Use the prepared vectors and pinned SQLite object. Prepare each capture
once in a fresh directory. Keep it unchanged across workers.

```sh
export XLLC="$PWD/build/xllc"
v=verification/storage
for n in 0 3; do
  python3 -B "$v/incremental_faults.py" --level "$n"
done
for scope in full tiny; do
  profile=
  if [ "$scope" = full ]; then profile=--full; fi
  d="build/incremental-$scope"
  python3 -B "$v/incremental.py" "$d" $profile --prepare build/vectors
  python3 -B "$v/incremental.py" "$d" $profile --native --stride 8
  python3 -B "$v/incremental.py" "$d" $profile --stride 1
  python3 -B "$v/incremental.py" "$d" $profile --stride 8
  python3 -B "$v/incremental.py" "$d" $profile --native --stride 1
done
```

The fault controls use synthetic maps, including equal-root siblings, an
empty value and an empty trie. They test malformed records, short scratch,
immutable conflicts and SQLite sibling substitution. Separate workers die
immediately before commit or after successful commit of a non-genesis
successor. Both adapters must recover the exact acknowledged prefix.
These process exits do not model a power loss during a filesystem barrier.
