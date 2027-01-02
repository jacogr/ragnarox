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

## Recovery as forks grow

[The growth probe](../verification/storage/growth.py) takes the same signed
captures at stride 8 and publishes a single native log per scale. The Tiny
families share one genesis. Fallback, fuzzy_light and storage_light also
share their first transition. Deduplication compares the complete captured
fields at each repeated header hash, including the original wire, encoded
map, sealer, execution facts and header ancestry. Conflicts stop the run.
The 1,000 Tiny transitions plus eight anchors therefore give **999 unique
versions**. Full ticket and fallback have separate anchors and keep separate
logs with both branches.

The driver supplies the writer's exact 213-byte tip and accepted target
manifest separately to four fresh readers in resident, bounded, bounded,
resident order. All four must admit that tip and index every version. A
reader starts at the same target across Tiny scales, seven changes past
genesis. The first Full read is the first branch's slot 3. Each reader
then visits every other version in the same shuffled order. All lookups
start from a reset path. The independent capture, ordered map, Python trie
root and complete wire checks follow each timed operation.

The resident reader retains the log and journal row descriptors. The
[bounded reader](bounded.xlls) retains a file descriptor, packed keys and
locations with value digests. Both verify the entire transaction chain at
open. Bounded replay hashes each value for later reads and rechecks it on
fetch. The probe overwrites and releases its largest-transaction scratch
before requesting any state. Both readers also need the same RXD1 path
buffers and the accepted history from the caller.

With the captures above, run these outside other timed panels.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/growth.py build/incremental-tiny
python3 -B verification/storage/growth.py build/incremental-full --full
```

### Growth results on Darwin arm64

With XLLC `0.0.261231.1152-b8990ce` at `-O3`, the 24 fresh readers
completed all checks. Each range covers two runs per reader per log.
These are local observations with no cold-cache guarantee.

Tiny capacities in bytes include adapter handles in the retained columns.
Resident retains the log and needs no separate replay scratch. The bounded
index still grows by 96 bytes per version (32 for the key and 64 for the
location). Its temporary space follows the largest mutation.

| Transitions | Versions | Log | Resident retained | Bounded retained | Bounded temporary | Common path buffers |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 80 | 79 | 1,687,184 | 1,690,176 | 8,320 | 159,811 | 10,679,147 |
| 256 | 255 | 20,134,681 | 20,143,305 | 25,216 | 2,677,272 | 13,909,473 |
| 800 | 799 | 67,583,954 | 67,609,986 | 77,440 | 3,628,818 | 14,363,546 |
| 1,000 | 999 | 129,049,766 | 129,082,198 | 96,640 | 3,628,818 | 14,363,546 |

At 999 versions the largest common allocation was the 65,536-cell table
(10,485,760 bytes). Only 2,191 cells were used at peak. Path records took
up to 3,837,778 bytes. Sizing the table from verified bounds could reduce
the reconstruction footprint independently of the catalog.

The following times are wall milliseconds at 999 versions. First read
adds the initial lookup to open. The pass sums all lookups including the
first, with 4,473 row reads per pass. Timings exclude compilation, host
buffer setup and disposal, receipt comparison and external oracle checks.
Peak RSS covers the whole worker including host and oracle in decimal MB.

| Reader | Open | Initial lookup | First read | Lookup pass | Peak RSS (MB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Resident | 203.85–243.08 | 0.54–0.64 | 204.49–243.62 | 2,581–2,605 | 256–261 |
| Bounded | 411.24–440.46 | 0.79–0.90 | 412.03–441.37 | 4,271–4,491 | 123–128 |

Open accounted for over 99% of first read time in all four runs. A
verified prefix could reduce that startup cost. It would leave the cost
of fetching and checking each requested path to be measured separately.

Each Full control had only five versions and 11 row reads per pass.
Across the two logs resident retained about 2.42 MB. Bounded retained
1,216 bytes and used about 2.29 MB temporarily. Both reserved about
12.84 MB for paths. These controls check sibling recovery at Full sizes
and cannot establish a Full growth trend.

### Proposed catalog boundary

A future catalog could bind a verified log prefix to a specific store
identity, generation, end offset and tip digest. Retain the expected
catalog commitment with the trusted owner. For each accepted header bind
its hash, posterior root, signed wire digest, parent, checkpoint distance
and immutable location. Build the first catalog only after full verification.
A checkpoint must preserve its parent link even though state reconstruction
can start there. A fork lookup must still check every root on its requested
path and compare selected bytes with the independent accepted history.

Validate the catalog against the trusted receipt before following offsets.
Replay and verify only the suffix after that prefix. Refuse a stale tip,
a mismatched store or a divergent suffix. Fall back to full verified replay
when the catalog is unavailable and the trusted floor can still be met.
Compare this design on the same histories with interrupted publication,
damaged retained values, missing parents and substituted sibling paths.
The current probe checks a writer receipt in the same experiment. It does
not implement a durable trust anchor or authorize dropping old versions.

### Verified prefix prototype

The [native probe](../verification/storage/prefix.xlls) operates on a
private, stopped RXD1 store with one immutable insert per transaction.
The caller holds the read descriptor and immutable output buffer through
the last lookup. There is no node integration, concurrent publication,
durable owner storage or recovery of an uncertain journal commit.

The independent owner supplies the exact selected RXT1 tip and a receipt
containing an earlier verified tip and the BLAKE2b-256 digest of its
catalog. For the first build use the store's generation-zero tip and no
catalog. Compare the observed tip with the selection before admission.
The owner also supplies the accepted versions in publication order. This
prototype requires the digest and size of each canonical RXD1 value in
addition to the accepted target and parent. The fixture derives these from
the source maps and wire before writing the log.

RXV1 starts with four magic bytes and the complete 213-byte prefix tip.
Each 177-byte row contains the 97-byte target, 32-byte parent hash, 32-byte
value digest, eight-byte value size and eight-byte absolute value offset.
Both integers are little endian. The owner manifest omits the offset.
The tip binds the store identity, generation, end and predecessor chain.
Only publish a new receipt after successful recovery and publication of
the corresponding complete catalog.

* **Present catalog.** Authenticate all bytes before parsing. Check the
  prefix identity, exact floor, entries, contiguous locations and final
  prefix header on disk. Replay each subsequent transaction from that
  floor through the selected tip. Require the exact accepted insert,
  predecessor and transaction digest. Ignore staging beyond the selection.
* **Missing catalog.** Replay from generation zero and require an exact
  match at the owner's floor and selection. A present but invalid file
  fails admission. The owner must explicitly discard it before fallback.
* **Selected read.** Fetch the value from the pinned descriptor and check
  its digest before the ordinary RXD1 path checks. Damage in a skipped
  prefix value can remain latent until lookup. A failed file read or value
  digest fences the pin. Full replay still checks every transaction.

The [fixture driver](../verification/storage/prefix.py) independently
encodes RXT1, RXV1 and the expected owner receipts. It models interruption
with a partial temporary file, a renamed catalog ahead of its receipt and
a stale catalog after receipt advancement. These tests exercise observable
file states without claiming power-loss durability. The synthetic fork
checks every split including a fully cached log with zero replay scratch.
The optional captures exercise a Tiny checkpoint and both Full stores.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/prefix.py --level 0
python3 -B verification/storage/prefix.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

This is a correctness experiment. It still scans the accepted metadata,
rebuilds the packed output and uses linear searches for keys and parents.
Skipping prefix payloads does not bound total open work or establish a
speedup.

### Publishing a catalog and its owner receipt

The [native publication probe](../verification/storage/prefix_pair.xlls)
uses a private stopped journal and a separate trusted owner directory.
One operator holds the journal's existing exclusive lock until the last
read. Both directory roots must already be durable and under the caller's
control. The caller supplies the last acknowledged receipt independently
of these files and an exact accepted selection. No node, signing path or
live database reads these files.

The owner file `receipt` is 282 bytes. It contains `RXO1`, one slot byte
(0 or 1), the complete 213-byte RXT1 tip, the 32-byte RXV1 commitment and
a BLAKE2b-256 checksum of the preceding 250 bytes. The checksum detects
damage. Trust comes from the owner and the independent acknowledgment.
Only explicit provisioning of a fresh owner can start from generation zero.

1. Check the observed journal tip against the exact selection. Authenticate
   the owner's current slot and recover through the selected tip. An absent
   selected catalog permits full verified replay across the acknowledged
   floor. An unavailable owner, damaged receipt, bad slot or other read
   error fails the operation. Neither staging file nor the alternate slot
   participates in selection.
2. On explicit advance, write `rxv.pending` in the journal directory,
   sync and close it, rename it over the inactive `rxv.a` or `rxv.b` and
   sync that directory. The old owner and its selected slot remain intact.
3. Repeat the write, file barrier, close, rename and directory barrier in
   the owner directory for the new receipt. Return the new acknowledgment
   only after both directory barriers. On failure discard the trial reader
   and reopen under a new lock.
4. After an uncertain owner rename, require the alternate slot and exact
   selected tip. Replay from zero across the acknowledged floor, compare
   the rebuilt catalog with any present selected file and reconstruct the
   entire receipt. Repeat the barriers before admitting the reader. A retry
   at that tip returns the same receipt without another slot change.

The [offline driver](../verification/storage/prefix_pair.py) pauses a
native writer after an interior publication, provisions the first catalog,
then advances the journal with both forks retained. Fresh processes exit
after one staged byte, file sync and close, rename, and directory sync for
each file. Reopen checks the old or new owner, all selected paths and an
idempotent retry. Signed histories target the gap after the catalog
directory barrier and the gap after the owner rename before its barrier.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/prefix_pair.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/prefix_pair.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

Process exits exercise visible file states and descriptor release. They
cannot establish how a device behaves on power loss. An independent owner
must retain its acknowledged floor and reconcile an uncertain advance
before choosing another target. Rolling back all trusted inputs together
is outside this experiment.

For a later matched growth comparison, reuse the same Tiny scales, Full
controls, accepted histories and lookup order. Vary the verified prefix
on each fixed log and compare full replay, suffix recovery and lost
acknowledgment recovery. Report publication barriers separately from open,
first lookup and the remaining reads. Account for both disk slots, owner
bytes, pinned output, cache input, replay scratch, shared reconstruction
buffers and worker RSS separately.

### Matched startup results

The [startup driver](../verification/storage/startup.py) ran on Darwin
arm64 with XLLC `0.0.261231.1152-b8990ce` at `-O3` on the #677 base.
Run it outside other timed work after preparing the same signed captures.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/startup.py build/incremental-tiny \
  --full build/incremental-full
```

One build served 60 fresh reader processes. Each scale used one stopped
journal hard-linked into private cases. Before and after each reader the
parent checked the inode, full BLAKE2b-256 digest against the independent
log encoding, and exact tip. All 120 checks passed. These scans warm the
shared OS page cache. Each range covers **two observations**, forward and
reverse order, with no cache eviction. These results cannot predict cold
storage latency or tail percentiles.

The bounded reader verifies the whole log. Missing removes the selected
midpoint catalog while retaining its owner. Middle acknowledges the first
floor(N/2) versions. Tip acknowledges all versions. Lost uses the same
published files as Tip with only the midpoint acknowledgment available to
the caller. It must replay across that floor to reconcile the owner.
Midpoint splits by version count, so its share of log bytes can vary.

First read below is wall milliseconds for native open plus the same initial
lookup used by the growth study. Open includes lock and admission barriers.
The bounded adapter releases the lock during open. The catalog reader holds
it until close. Timings exclude compilation, host setup, scratch disposal,
external receipt comparisons and independent oracle checks. Each lookup
includes reconstruction and ordered materialization. Every reader checked
all signed wires, ordered maps and Python trie roots.

| History | Bounded | Missing | Middle | Tip | Lost | Advance |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tiny 79 | 13.99–25.24 | 13.32–68.95 | 14.55–19.01 | 8.01–15.13 | 12.01–13.07 | 28.71 |
| Tiny 255 | 63.34–64.15 | 65.26–70.59 | 17.52–17.75 | 6.13–13.61 | 60.70–61.01 | 48.76 |
| Tiny 799 | 197.68–198.06 | 185.95–217.87 | 36.04–40.36 | 15.34–18.29 | 193.88–208.42 | 70.27 |
| Tiny 999 | 362.26–412.59 | 358.73–434.00 | 45.58–50.43 | 8.20–13.42 | 353.21–367.47 | 63.13 |
| Full fallback 5 | 22.98–26.75 | 22.29–24.43 | 15.41–21.72 | 14.80–18.75 | 22.69–125.42 | 30.40 |
| Full ticket 5 | 21.74–28.12 | 32.65–37.31 | 16.22–20.29 | 15.48–22.17 | 24.71–28.57 | 35.36 |

Advance is **one separate operation per history** from midpoint to tip.
It includes lock acquisition, suffix recovery, both file replacements and
their barriers. It excludes the original journal writes and initial owner
provisioning. The 125.42 ms Full fallback observation includes 90.05 ms
in the lock acquisition interval. The other lost-acknowledgment run spent
0.16 ms there. Both are retained. The cause of the delay is unknown.

At 999 versions each reader fetched 4,473 rows. The remaining pass below
sums the other 998 lookups, excluding oracle checks. Open and lookup are
wall milliseconds. Remaining time is in seconds. Sizes are bytes.

| Route | Open (ms) | Initial lookup (ms) | Remaining (s) | Retained | Replay scratch | Catalogs on disk |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Bounded | 361.50–411.76 | 0.76–0.83 | 3.89–4.13 | 96,640 | 3,628,818 | 0 |
| Missing | 357.97–433.24 | 0.76–0.77 | 3.96–4.14 | 178,000 | 3,628,818 | 0 |
| Middle | 44.87–49.67 | 0.72–0.75 | 4.07–4.45 | 178,000 | 1,680,733 | 88,540 |
| Tip | 7.50–12.69 | 0.70–0.73 | 3.91–3.94 | 178,000 | 0 | 265,580 |
| Lost | 352.48–366.68 | 0.73–0.78 | 3.91–4.00 | 178,000 | 3,628,818 | 265,580 |

Retained counts the native handles and index or pinned catalog output.
Each catalog reader also allocated 177,040 temporary input bytes even on
a miss and a separate 282-byte receipt output. Each catalog case had one
282-byte owner file. Disk figures count logical bytes in the selected case
including both slots when present. The shared log was 129,049,766 bytes.
All workers received the same 168,831-byte accepted manifest plus target
and capture metadata, and reserved 14,363,546 bytes for paths. Worker
peak RSS including the Python host and oracle ranged from 124 to 144 MB
across these ten runs.

A current catalog reduced startup time on the larger warmed histories.
It still requires metadata scans and additional retained space. Missing
and lost cases paid full replay costs. The remaining pass took several
seconds on every route, so the first-read improvement alone does not
establish faster sustained reads or justify changing the deployed store.

The [verified read profile](../verification/storage/READ_PROFILE.md)
separates the remaining pass into native read, verification, reconstruction
and materialization costs. It also reports the separate oracle cost and
compares traced readers with unmodified controls.

### Restarting a verified writer

The [one-shot native writer](../verification/storage/writer_restart.xlls)
operates only on private stopped fixtures under the RXO1 trust assumptions
above. The resident writer keeps its published values in staging. The
verified catalog supplies read locations but cannot write. This experiment
uses its reader to reconstruct the actual parent and a disposable journal
session to stage one immutable RXD1 insert. SQLite remains authoritative.
There is no signing, fork choice, bootstrap or checkpoint creation here.

The caller supplies an independent acknowledged RXO1 receipt, the exact
successor RXT1 header, the accepted manifest through that successor and
one canonical delta. Hold the stable exclusive journal lock throughout.
Admit the selected catalog and replay every committed mutation even on a
cache hit, so damage on another branch fails before any write. Resolve the
parent by signed hash, check every root from its checkpoint, reject repeated
keys and validate the candidate through `delta.put`. Its staged header
must equal the complete expected successor.

| Disk tip | Owner | Action after verification |
| --- | --- | --- |
| Acknowledged | Acknowledged | Append once and publish tip, catalog and owner in order |
| Successor | Acknowledged | Finish catalog and owner publication |
| Successor | Successor | Repeat barriers and return the same acknowledgment |
| Any other combination | | Refuse without modifying the journal |

Only the first case permits truncation. Compare every byte after the old
committed end with the corresponding prefix of the staged header and
payload in chunks of at most 4 KiB. Refuse short reads, disagreement or an
overlong tail. Recheck the disk tip immediately before replacing matching
staging. Sync the appended log before replacing the tip through a synced,
closed temporary file, rename and directory barrier. Then use the RXO1
publication protocol. Release the receipt only after successful close.
On failure discard the session and reopen with the same intent. A failed
call may already have committed the successor.

Metadata is O(N) for 3 through 1,024 entries including the successor.
Supply 169 bytes per accepted entry and two disjoint catalog buffers of
217 + 177N bytes each. Replay and staging share one 4 MiB maximum mutation
buffer including 49 bytes of framing. The independent candidate can occupy
another 4,194,255 bytes. Parent records use at most 8 MiB of disjoint path
storage for depths 1 through 7. The arena holds at most 65,536 cells
(160 bytes each) and scratch holds 4,096 edits (56 bytes each) on the
tested ABI. Supply disjoint live buffers throughout the call. Insufficient
space fails closed. These limits exclude fixed handles, fixture generation,
Python transport and the independent oracle. The writer streams the log
but still pays full replay cost and the journal continues to grow.

The [offline driver](../verification/storage/writer_restart.py) exits fresh
processes at 17 points across log writes and sync, replacement of each of
the three published files and loss of the final acknowledgment. It checks
both equal-root sibling paths, retries, rotates slots and forces replacement
errors before and after the tip commit. Signed Tiny and Full controls repeat
five cuts and compare each recovered wire, map and root with the captures.
These are process exits on a running filesystem. Power loss remains untested.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/writer_restart.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/writer_restart.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

### Preconditions for later reclamation

Freeze a verified retention plan for block and state windows, unresolved
forks, finality, duties, audit, dispute, custody and permanent safety
records. Include every retained state's checkpoint and intermediate deltas,
replay anchors and all recoverable owner generations. RXD1 combines wire
and state. Each RXT1 mutation commits to its predecessor. Deleting rows
in place would invalidate those commitments.

A future compactor would need a fresh identity, complete verified coverage,
a durable owner switch and a recoverable old generation. Close admission
before retirement. Bounded readers keep descriptors beyond the admission
lock, so require positive cross-process reader accounting or demonstrated
offline exclusivity. Unknown readers, outstanding views, rollback dependencies
or an uncertain switch block reclamation. This experiment retires no files.

### Frozen retention experiment

The [native planner](../verification/storage/retention_plan.xlls) consumes
two verified RXV1 catalogs for a private stopped store. The
[driver](../verification/storage/retention_plan.py) derives two independent
RXO1 acknowledgments from accepted fixture bytes. It replays the earlier
generation and then the current log across that exact earlier floor,
comparing both rebuilt catalogs with the expected bytes. The native call
requires both receipts, distinct slot numbers, matching store identities,
increasing generations, exact catalog commitments and the same earlier
rows in both catalogs. An inactive slot alone provides no rollback authority.
The planner itself performs no I/O. Only use it with these verified inputs.

The caller freezes the complete policy snapshot with those generations.
The first 97 bytes contain both receipt seals in generation order, best
and finalized indices, block and state windows (four little-endian u64
fields) and one archive mask (block bit 0, state bit 1). Each 47-byte row
contains the exact 32-byte signed hash, parent index (u64), slot (u32),
known mask, hold mask and pin-presence mask. Genesis refers to itself.
The eight hold bits in ascending order represent replay anchor, unresolved
fork, finality, duty, audit, dispute, custody and safety references. All
eight must be known, even when clear. Pins use the archive bit positions.
Unknown bits, incomplete rows and inconsistent ancestry fail before output.

The trusted caller supplies the authenticated selection, signed slots,
complete holds and aggregated pins. Seals identify the owner generations.
They cannot prove that the caller disclosed every obligation or froze all
readers. The fixtures model these external inputs. Permanent safety journals,
custody bytes and version metadata stay outside this policy.

The planner uses `history.plan` for separate block and posterior windows.
A reverse pass follows every required posterior through the actual parent
chain to depth zero, even when a replay anchor stops the logical replay
route earlier. Each output byte describes one version. Flags can overlap.

| Mask | Meaning |
| --- | --- |
| 1, 2 | Logical block and state retention respectively |
| 4, 8 | Active subtree and unresolved replay route respectively |
| 16 | Required ancestor for a retained state, including its checkpoint |
| 32 | Combined RXD1 value needed for a block, state or state dependency |
| 64, 128 | Earlier and current RXT1 prefix obligations respectively |

Every current row carries bit 7. Even a row with no logical or checkpoint
need belongs to the committed chain. **No row in either required prefix is
physically reclaimable in place.** This plan neither switches generations
nor proves reader drain. Scratch is fixed at 1,024 history rows, policy
decisions and dependency flags. The snapshot, catalogs and one output byte
per row grow linearly up to that cap. Keep input and output buffers disjoint.

The oracle walks each lineage independently and uses the original fixture
paths. Controls include equal-root forks, overlapping holds, both slot
orders, archive and asymmetric windows, a stride boundary, 1,024 entries
and refusal at 1,025. Signed histories use synthetic holds and actual slots.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/retention_plan.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/retention_plan.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

### Scoped reader drain on a stopped store

The [native guard](../verification/storage/reader_drain.xlls) tests one
private five-version RXD1 fixture. A bounded reader opens a
separate log descriptor. Its reads can outlive the stable journal lock.
Acquiring that lock alone therefore leaves a gap in any retirement proof.

The operator controls a private immutable namespace and every participant.
Before spawning workers the host opens the original gate and log and keeps
these reference descriptors live to prevent inode reuse. The host supplies
their device and inode pairs, the accepted manifest, exact store identity
and independent RXO1 acknowledgment. Under the existing exclusive gate
the native guard checks the current receipt and tip, then replays the
chain through a new bounded descriptor. A trusted host callback uses
`fstat` on the actual gate, journal log and new reader descriptor while
the locks are held. It requires distinct gate and log identities and
single-link regular files. Uncertain participation, ownership or file
identity prevents admission.

1. Each reader acquires a nonblocking shared `flock` on its new log
   descriptor before releasing the gate. Retain the handle through the
   last borrowed view. An active transaction prevents close.
2. A drainer acquires the same gate, repeats admission and requests a
   nonblocking exclusive lock on its own independent log descriptor.
   A surviving shared lock defeats the attempt. The gate excludes new
   admissions while the proof is held.
3. The proof exists only while both locks remain held. Close the log
   before the gate. A crash, failed close or release grants no continuing
   authority. Reacquire and recheck from scratch.

The [driver](../verification/storage/reader_drain.py) uses pipe barriers
to stop a reader during admission and after gate release. It exercises
two independent readers, borrowed bytes, staggered closes, process exits
during handoff and read, a crashed drainer and fresh admission. Independent
opens test both locks directly. On the tested local filesystem, `dup` and
`fork` preserved the shared lock until the last close. Explicit unlock
through a duplicate on a separate scratch file released the original
lock as well. Participants must never explicitly unlock a guarded
descriptor or let a borrowed view outlive its transaction.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/reader_drain.py --level 0
python3 -B verification/storage/reader_drain.py --level 3
```

These locks are advisory. A nonparticipating reader can open the same
file without taking one. The host must independently establish exclusive
control of admission, including all earlier readers. The experiment
cannot discover an unknown reader or protect against path replacement.
The driver accepts Darwin and Linux x86_64 or aarch64. The master-only
Verify storage workflow runs both levels after transactions on each native
Linux runner. The driver reports kernel, machine and level. An unsupported
host or unexpected lock outcome fails the run. Only claim results on
hosts and filesystems with passing controls. No durable flag, generation switch,
deletion, production reader or signing change is involved.

### Offline copy into a new identity

The [native copy probe](../verification/storage/generation_copy.xlls)
uses a stopped, privately controlled source and a fresh sibling directory.
The [driver](../verification/storage/generation_copy.py) checks directory
identities, an empty destination and ordinary single-link source members
before writing. It assumes nobody can rename or replace paths during the
experiment. Under the stable source gate, require exact committed length,
both independently acknowledged generations, both disk catalogs, the
current receipt, full replay and a frozen archive plan for both payloads.
A missing slot or extra log tail prevents copying. Only the 32-byte instance
changes. Genesis, profile and full mode must agree.

The copy streams two intervals in original publication order. It verifies
each source header, signed key and immutable value commitment against the
accepted manifest. Reuse the canonical RXD1 payload, recompute every RXT1
header from the new initial tip, sync the log and replace the tip at each
boundary. Publish the earlier RXV1 and RXO1 pair before writing the suffix.
Publish the current pair in the alternate slot. Both stores retain the
earlier catalog and current owner file. The earlier acknowledgments are
external fixture inputs.

The candidate mapping starts with the earlier and current receipts for
the source, then the same two for the destination. Each following entry
contains both 213-byte headers and one shared 177-byte catalog row. Thus
each identity, generation, end and header commitment maps to the same
signed hash, posterior root, wire digest, checkpoint distance, parent,
value digest, length and offset. The independent oracle requires an exact
bijection in order. A truncated, duplicated, reordered or substituted
entry invalidates the entire mapping.

A fresh verifier receives the destination, instance, candidate table and
independent fixtures. It inherits no source descriptors and receives no
source path. It derives both expected chains again, checks the table,
replays from zero and across the earlier floor, then compares every wire,
ordered map and root with the oracle on both generations. Only a successful
verifier response completes the in-memory mapping. Source file identities
and bytes are checked even on failure. The driver also reopens the original
forks. Workers exit after the earlier receipt and after the final synced
log and tip before the last receipt. Both incomplete destinations lack a
complete mapping. Neither is reused.

This is a full copy. Preserving both prefixes and every fork leaves **zero
logical byte savings**. An existing RXT1 chain needs all predecessors.
A new chain could omit an entire obsolete branch only under a different
coverage contract. RXV1 still requires a parent for every non-genesis row,
including checkpoints, so every retained branch needs its ancestry back
to genesis. Neither logical expiry nor this copy authorizes retirement,
a live switch or a change to signing.

Both optimization levels gave these byte counts on Darwin arm64. Each
completed store counts the log, tip, both catalog slots, lock and owner.
The two partial sizes are separate interrupted attempts, measured after
the earlier receipt and after the final tip. The largest temporary file
is the current catalog during publication. These are logical file sizes,
excluding filesystem allocation and directory overhead.

| Fixture | Each store | Partial 1 | Partial 2 | Largest temporary file | Mutation buffer | Mapping |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Equal-root fork | 4,567 | 2,637 | 3,465 | 1,102 | 257 | 4,143 |
| Tiny 79 | 1,715,725 | 1,690,485 | 1,701,525 | 14,200 | 159,811 | 48,765 |
| Full fallback | 2,420,496 | 2,353,715 | 2,419,394 | 1,102 | 2,286,580 | 4,143 |
| Full ticket | 2,421,096 | 2,354,315 | 2,419,994 | 1,102 | 2,287,180 | 4,143 |

The native stream uses one mutation buffer up to 4 MiB plus 426 bytes of
header output per interval row. Metadata grows linearly to 1,024 entries.
The final table takes 1,128 + 603N bytes in memory. Catalog admission and
retention use the separate buffers described above. These figures exclude
the Python oracle, which constructs both complete logs and fixture records,
temporary host copies, process transport and independent path verification.
They do not measure peak process memory.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/generation_copy.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/generation_copy.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

### Offline selection and rollback

The [selector probe](../verification/storage/handoff.xlls) changes only a
disposable preference record outside the two stopped five-row stores.
Both complete generations, four owner acknowledgments and the verified
copy mapping remain intact. This is a simulation of writer admission.
It grants no actual write permit, starts no node and performs no signing,
live switch or retirement.

The [parent harness](../verification/storage/handoff.py) holds an
independent acknowledged selection, at most one registered transition and
a flag for uncertain release. Workers consult that parent over pipes after
taking the coordinator gate. A visible selector alone cannot authorize
admission. The witness survives worker exits only. Loss or rollback of the
parent itself needs a separately durable authority outside this experiment.

Each operation holds one stable exclusive coordinator gate for its whole
lifetime. No earlier simulated writer can overlap a transition. The host
pins the original gate and log identities and assumes a closed group with
stable private paths. Both store gates and both exclusive log locks are
acquired in instance order. With both drains held, recheck file identities,
contents, exact tips, receipts, manifests, the full mapping, both policy
snapshots and every fork. Outstanding readers, unknown holds, mismatched
evidence and unavailable authority prevent the operation.

The 109-byte RXS1 record holds the four-byte magic, a little-endian u64
epoch, one side byte, a 32-byte evidence digest, the previous selector's
32-byte digest and a 32-byte checksum. The evidence covers a fresh
experiment identity, the mapping with both receipt pairs, accepted rows
and both complete archive plans. Rollback advances the epoch again and
selects the earlier identity. Replaying a request for the original A
after A → B → A fails because the exact predecessor has changed. Overflow,
a different commitment or a changed source requires refusal.

| Parent state | Disk selector | Action after fresh verification |
| --- | --- | --- |
| Acknowledged, no pending change | Exact floor | Simulate admission for that floor or register one successor |
| Registered intent | Exact predecessor | Retry only the registered publication |
| Registered intent | Exact successor | Repeat barriers, recheck bytes and advance the witness |
| Advanced, release uncertain | Exact successor | Block admission until the exact retry closes successfully |
| Other combinations | Any | Refuse and retain both generations |

Publication uses a synced temporary file, close, rename and directory
barrier. Reopen, repeat barriers and compare the entire selection before
the parent advances its floor. Confirmation follows successful handle
release. A lost reply can be confirmed without publishing twice.

The driver tests ten boundaries in each direction. Nine terminate workers
around intent registration, staging, rename, barriers, verification,
witness advance and response loss. One models an uncertain close report
after the real handles close. It also checks two competing admissions,
a transition racing an admission, borrowed views, duplicated descriptors,
changed evidence, a stale selector and delayed retries. Every worker
outcome includes an unchanged-tree check for both stores. This is a
process-visible test on a local filesystem. It does not simulate power
loss or establish distributed fencing.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/handoff.py --level 0
python3 -B verification/storage/handoff.py --level 3
```

### Long-lived writer verification

The [native probe](../verification/storage/stream_writer.xlls) creates one
fresh private journal and holds its exclusive gate for the entire history.
It accepts one immutable RXD1 row per durable commit, including genesis and
stride-eight checkpoints. This is separate from restart recovery. It never
replays a growing log on every insert or publishes RXO1 receipts. The
independent host supplies the exact accepted row and expected RXT1 header.

A disposable single-row journal session stages the canonical mutation
through `delta.put`. Before touching the log, check index space, framing,
value digest, candidate wire and root, expected successor, key uniqueness,
parent hash, prior root and checkpoint distance. Even a checkpoint needs
the correct earlier signed parent. A preflight failure returns no receipt.
Discard the failed path scratch and recover the parent before retrying.

Only an exact disk tip and exact old log length permit publication.
The writer refuses even a byte-matching unpublished tail. Sync the log
after each row, then write, sync, close and rename the replacement tip and
sync the directory. A failed publication fences both reads and writes,
including through a previously borrowed reader. Close and reopen against
independent evidence. A failed call can already have committed its row.

The live index uses one native location and one copied 97-byte target per
slot up to 1,024 entries. The key borrows the copied target. Values are
fetched by offset and checked by digest. One reusable mutation buffer
holds up to 4 MiB including 49 bytes of framing. The separate active path
keeps input bytes pinned through the last arena read. Use disjoint buffers,
at most 65,536 arena cells and at most 4,096 edits per record. These limits
exclude fixture and oracle allocations.

The [driver](../verification/storage/stream_writer.py) poisons the mutation
buffer and accepted row after every put. It checks every acknowledged
prefix against an independent byte oracle and compares the complete log
and tip with a separate resident writer. After poisoning the old path,
reconstruct every fork in reverse order. Then repeat in a fresh process
from the exact observed tip. Synthetic controls include an empty state,
equal-root siblings, a checkpoint crossing and a return to the other fork,
insufficient capacities, duplicate keys, a damaged read, failed replacement,
an uncertain committed result and nine abrupt worker exits.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/stream_writer.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/stream_writer.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

These are untimed controls. The host builds complete expected histories,
inspects the log after each insert and keeps independent capture data.
No measured writer comparison, restart throughput or power-loss claim
follows from this experiment.

Both -O0 and -O3 on Darwin arm64 reproduced the following logical sizes
in bytes. The path column counts pinned record storage only. The arena,
edit array, index and test oracle are separate. The edit column is a
count of entries allocated for the largest record.

| History | Rows | Log | Mutation buffer | Path | Edits |
| --- | ---: | ---: | ---: | ---: | ---: |
| Synthetic fork | 13 | 5,406 | 257 | 1,256 | 2 |
| Tiny | 79 | 1,687,184 | 159,811 | 184,771 | 77 |
| Full fallback | 5 | 2,418,151 | 2,286,580 | 2,351,686 | 16 |
| Full ticket | 5 | 2,418,751 | 2,287,180 | 2,352,286 | 16 |

### Resuming a nonempty stream

The [resume probe](../verification/storage/resume.xlls) takes the exact
independently expected RXT1 tip and one accepted row per generation.
It holds the exclusive journal gate from replay through the last append.
Generic journal replay can admit replacements and batches. This writer
also checks each tag, key, value offset, size and digest against the
single-insert layout and requires the log to end exactly at that tip.

Before lending a reader, reconstruct every version from its own checkpoint.
Check the signed wire digest and parent, previous root, checkpoint distance
and Gray Paper state root even on branches outside the next write path.
Copy the targets and retain 32 bytes per recovered key. Replay reuses the
4 MiB transaction buffer, up to 8 MiB of pinned path records, 65,536 cells
and 4,096 edits. The combined index still holds at most 1,024 versions.
The host supplies the independent manifest and oracle outside these limits.
This exhaustive check revisits ancestors and scans earlier keys.

The [driver](../verification/storage/resume.py) destroys scratch contents
before reading the recovered history. It checks ordered maps, inclusive
ranges, singleton ranges, wires and roots again after continuation and
after a separate reopen. Every successful put must preserve the entire
earlier byte prefix. Controls include a resealed transaction with an
incorrect state, an upsert, equal-root siblings, stale and future tips,
insufficient scratch and a competing writer.

Nine worker exits interrupt checkpoint publication after a resumed delta.
Before rename, the old prefix remains readable and resume refuses to
alter the unpublished tail. After rename, a new process requires the
advanced tip and appends on both sides of the fork. This experiment
neither repairs tails nor simulates power loss. It has no RXO1 owner,
signing authority or production role.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/resume.py --level 0 \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/resume.py --level 3 \
  --tiny build/incremental-tiny --full build/incremental-full
```

### Counting repeated reads during resume

The linear reuse policy keeps the last verified path only within one
locked traversal. A delta may continue it when the accepted parent
hash matches the current target exactly. The decoder still checks
depth, wire, prior root and resulting root. A checkpoint starts empty.
A switch restores the selected parent from its own checkpoint.
Any failure discards the local path and closes the pin and gate.
The first append after admission must position its own path.

Use `--linear` for that policy and `--exhaustive` on the resume driver to reconstruct every path from
scratch. Both policies run the same refusal and interruption cases
and exercise all thirteen synthetic prefix lengths. The separate
[count driver](../verification/storage/resume_counts.py) constructs
one stopped journal per signed history with the independent byte oracle.
It reopens each journal under both policies and verifies every ordered
map, range, wire and root again outside the counters.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/resume.py --level 3 --exhaustive \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/resume_counts.py \
  --tiny build/incremental-tiny --full build/incremental-full
```

The native counters cover successful `delta.get` calls and their RXD1
value bytes during admission. Each policy first verifies the same
complete RXT1 chain and indexes every mutation, then separately reads
one tag per row and reconstructs every target at least once. These
counts exclude initial sequential replay, tag reads and subsequent
view checks. They describe logical work only. The driver predicts
the same calls and bytes independently from the fixture path indices.

On Darwin arm64 at -O3, actual calls and bytes matched the projections
in every row. Eight Tiny families contributed 1,000 transitions and
eight anchors. Comparing all repeated inputs left 999 distinct versions
including genesis, with 123 checkpoints, 869 continuations and seven
switches. Each Full history has five versions including its own anchor.

| History | Policy | Reads | Value bytes | Projected reverse key comparisons |
| --- | --- | ---: | ---: | ---: |
| Tiny | Exhaustive | 4,473 | 937,803,339 | 2,280,479 |
| Tiny | Reuse | 1,008 | 129,830,951 | 508,489 |
| Full fallback | Exhaustive | 11 | 11,617,105 | 41 |
| Full fallback | Reuse | 6 | 4,703,372 | 20 |
| Full ticket | Exhaustive | 11 | 11,620,105 | 41 |
| Full ticket | Reuse | 6 | 4,704,572 | 20 |

The mandatory Tiny target pass reads 128,788,028 bytes. Ancestor reads
fall from 3,474 (809,015,311 bytes) to nine (1,042,923 bytes). Each Full
switch still needs the genesis checkpoint. Both policies use one path
of 3,837,778 bytes for Tiny, 2,351,686 for fallback or 2,352,286 for ticket.
The 8 MiB path ceiling, 4 MiB transaction ceiling, arena, edits, packed
keys and 1,024-entry index bounds are unchanged. Only two 64-bit totals
leave the traversal. No path survives admission.

For an index of N entries a successful lookup at zero-based position j
compares N − j keys. The Tiny target pass accounts for 499,500 such
comparisons. Ancestors add 1,780,979 or 8,989. Separate work remains
quadratic. Generic replay checks 498,501 older keys for duplicate
inserts. The link check visits 498,501 earlier targets and compares
both the candidate and the parent hash at each visit. Parent reconstruction
separately visits 498,501 earlier rows in exhaustive mode and 3,902
on switches with reuse. These are derived loop counts. No latency,
physical I/O or deployment conclusion follows.

### Indexed admission

The default resume driver now uses [a sorted permutation](keyorder.xlls)
only during admission. The generic bounded reader still supports upserts.
The optional ordered replay accepts only immutable 32-byte inserts and
copies every key into the existing packed buffer before sorting.
Bottom-up merges compare unsigned bytes through the first difference.
Two equal keys must eventually meet at the front of opposite runs.
Equality aborts admission before either the pin or the store is exposed.

The packed key bytes and permutation stay frozen under the gate. The
sort moves only positions. The [verifier](../verification/storage/ordered.xlls)
walks locations chronologically, requiring every resolved parent to
precede its child. A miss returns the count, which fails that check.
The current position and each resolved ancestor select a one-location
view of the pinned descriptor. The normal bounded read still compares
the exact key and checks the value digest. A failed read aborts admission
and closes the owner. There is no second descriptor or surviving sorted
index. Subsequent reads and puts use their original chronological index.

At most 1,024 positions need 2,048 bytes of unsigned 16-bit ordinals.
A temporary merge array adds 2,048 bytes during construction. These
4,096 bytes exclude the 24-byte borrowed slice and count, scalar counters
and fixed local descriptors. The seven-entry switch path takes 56 bytes.
The existing packed keys use at most 32,768 bytes. No additional key or
value copies persist. At most ten merge passes and eleven comparisons
per binary search suffice at capacity.

The signed count driver runs all three policies. It checks native sort
and search counters against independently computed merge costs and
midpoint depths. Scan counts follow the fixture paths and loop bounds.
Each direct read accounts for one exact location comparison. Counts
exclude common per-row checks of expected keys, wire fields, continuity
and roots, and all post-admission work.

| Tiny comparison source | Exhaustive | Linear reuse | Indexed reuse |
| --- | ---: | ---: | ---: |
| Replay duplicate scan | 498,501 | 498,501 | 0 |
| Sorted construction | 0 | 0 | 8,715 |
| Candidate duplicate scan | 498,501 | 498,501 | 0 |
| Immediate parent | 498,501 | 498,501 | 8,967 |
| Restoration duplicate scan | 498,501 | 3,902 | 0 |
| Restoration ancestry | 29,528 | 3,902 | 18 |
| Location keys | 2,280,479 | 508,489 | 1,008 |
| Total | 4,304,011 | 2,011,796 | 18,708 |

Both Full histories use 91 comparisons with exhaustive reconstruction
and 56 with linear reuse. Indexed fallback uses nine sort comparisons,
ten parent comparisons and six location comparisons. Ticket uses eight,
nine and six respectively. Neither switch needs another ancestor lookup.
All three histories retain the same logical reads and bytes as linear
reuse under indexed admission.

Run the resume driver with no mode flag, `--linear` and `--exhaustive`
for the same refusal and continuation cases. The
[order controls](../verification/storage/order_checks.py) include
empty, singleton, nonpower, full and oversized permutations, shared
prefixes, distant duplicates, malformed widths, replacements and
self, future and unknown parents. These checks cover process recovery
under the same local gate. No latency or physical I/O is measured.

### Publication faults after admission

The [offline driver](../verification/storage/resume_faults.py) builds two
images. A scratch copy of expanded IR redirects the write, fsync and
tip rename call sites to [test substitutes](../verification/storage/resume_faults.xlls).
The second image has no redirects. A fresh process uses it to verify
the observed store against independently generated synthetic history.

Arm injection after a successful resumed delta, once before publishing
the checkpoint at index 10 and separately before switching back to the
other fork at index 12. Count the selected syscall and the actual total
to detect a missed injection. Every case gets a new private store.

| Result | Visible tip | Remaining evidence |
| --- | --- | --- |
| Clean put or successful short-write retry | New, acknowledged | Exact new log |
| ENOSPC before any write | Old | Unchanged log, fresh writer can reopen |
| ENOSPC after one header byte or one payload byte after the tag | Old | 1 or 215 extra bytes |
| Log fsync EIO | Old | Complete unpublished row |
| ENOSPC after the second temporary tip byte | Old | Complete row and two staged bytes |
| Temporary tip fsync EIO or refused rename | Old | Complete row and complete staged tip |
| Successful rename reported as failed, directory fsync EIO or lost final receipt | New, unacknowledged | Exact new log |

Every failed call must return no receipt, fence the existing adapter and
refuse further writes. The zero-progress case leaves the old tip and
extent intact, so only the session fence blocks a valid retry.
Check every byte of the log, tip and any staging
file. Reopen all visible versions and compare their ordered maps, ranges,
wires and Gray Paper roots. A visible new tip requires fresh evidence for
that exact generation. A surplus tail blocks writer admission while the
old prefix remains readable. Neither case permits repair or republication.

These are syscall outcomes on a running local filesystem. The harness
does not exhaust a real disk, interrupt power or establish device durability.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/resume_faults.py --level 0
python3 -B verification/storage/resume_faults.py --level 3
```

### Isolated writer index at 4,096 positions

The [native probe](../verification/storage/runs.xlls) and
[driver](../verification/storage/runs.py) test a candidate index in
memory. They do not change the writer or admit a larger durable log.
The limit of 4,096 is a test point. The original writer stops at 1,024.

Keep the chronological targets and location descriptors stationary.
Each set bit of the published count represents one sorted interval
of positions. Search newest to oldest by clearing one bit per interval
and comparing all 32 key bytes when needed. A hit returns its original
position. Search only existing positions when checking a parent or
refusing a duplicate. Missing and malformed position results are distinct.

Before installation, stage the singleton and merge it with every
trailing run of equal width. The source on the left stays in the live
index. Output goes into the plan and cannot overtake the staged right
cursor. Discarding a plan leaves published bytes unchanged. The mock
owner installs only the merged suffix before advancing its count.

For width W of the installed suffix, preparation writes 2W − 1 positions
and installation writes W. This includes in-place copies. Across 1,024
appends the counters recorded 17,408 stores with a peak of 3,071 at one
append. Across 4,096 appends they recorded 81,920 with a peak of 12,287.
A power-of-two carry therefore still has linear worst-case movement.

| Input order at 4,096 | Duplicate checks | Parent checks | Merge comparisons | Prefix probe comparisons |
| --- | ---: | ---: | ---: | ---: |
| Sorted | 137,216 | 151,579 | 24,576 | 288,819 |
| Reverse | 159,744 | 133,210 | 24,576 | 270,439 |
| Random digest | 140,368 | 136,305 | 43,925 | 273,545 |
| Shuffled with 30 shared bytes | 140,385 | 136,518 | 43,964 | 273,757 |

Every prefix from zero to 4,096 gets a miss and a parent query, including
a second miss at zero. The native reverse reader used 12,589,056 comparisons
on those probes. Looking up every retained key at the end used 45,070
comparisons with runs and 8,390,656 with the reverse reader for each order.
These are native comparison counts. Separately, the original writer's
two comparisons per previous row would require 1,047,552 comparisons
at 1,024 and a projected 16,773,120 at 4,096. This projection excludes
root, wire and value checks.

The native ABI reports 848 bytes for the stream handle, 64 per location
and 97 per target. Include 8,192 bytes for live positions, 8,208 for the
disjoint plan including its two descriptors and 32 for counters. The
original 1,024-slot metadata occupies 165,712 bytes. Reserving both
fixed run arrays raises it to 182,144 bytes. At 4,096 slots the projected
linear metadata is 660,304 bytes and the run version uses 676,736 bytes.
These are simultaneous buffer budgets including the ordinary stream
handle. The mock uses only its arrays and host-owned count. Adding the
existing 4 MiB transaction, 8 MiB path, 65,536 cells and 4,096 edits
would give 23,974,784 bytes for those named buffers at 4,096. This
excludes stack frames, host inputs, recovery keys, test oracles and
process overhead. No RSS or timing measurement is implied.

Both optimization levels check all key hits, frozen old bytes and
borrowed addresses, unknown and forward parents, duplicates, abandoned
plans, exact capacity and overflow. At boundary counts rebuild each
interval independently by sorting chronological positions. Also replay
all targets into fresh native buffers and compare the final permutation.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/runs.py --level 0
python3 -B verification/storage/runs.py --level 3
```

### Private stream with live sorted runs

The verification-only `-Dstorage_runs` profile enables
[live lookups](../verification/storage/live_runs.xlls). The ordinary
writer keeps its 1,024 limit and original handle. The large profile tests
4,096 positions with the same on-disk format. Neither profile changes
node admission, signing or SQLite authority.

One nonreentrant owner holds the exclusive journal gate. Reopen verifies
the entire prefix using the selected admission policy. Build a fresh
permutation from chronological targets under the fence before lending
the first reader. A read searches the live runs, checks the exact
location key and narrows the active bounded adapter to that one slot
for its usual read and digest check. Restore both the count and slice
even on failure. No caller may retain or mutate a borrowed descriptor
after its owning session closes.

Every append checks the candidate and independent successor header,
prepares the entire suffix in private scratch and checks the signed
parent, depth and prior root. Check the same handle, location and
target buffers, limit, count and complete bound tip again before
publication. The plan never crosses a call boundary. Fence before
the physical tip and log checks. Keep the fence through log and tip
publication, target and location writes, permutation installation,
head and count updates and path advancement. The install requires
no allocation, lookup or additional file I/O. Only then allow a new
reader or release the receipt.

The [boundary driver](../verification/storage/live_runs.py) constructs
an independent stopped 4,094-version synthetic journal and publishes
the next two real transactions. The last switches to an older branch.
It checks old metadata, copied handles, a refused 4,097th put and every
value and an equal number of absent keys. Counts below cover only the
run search. Hits also undergo two exact location checks.

| Versions | Runs | Hit comparisons | Miss comparisons | Last append position stores |
| --- | ---: | ---: | ---: | ---: |
| 4,095 | 12 | 236,861 | 281,713 | 2 |
| 4,096 | 1 | 45,070 | 49,152 | 12,287 |

Three workers exit after the durable append, after the first position
store or just before clearing the fence. A fourth case returns failure
with a partial permutation. It must leave the adapter, borrowed reader
and writer unusable and return no receipt. Reject stale evidence and
reconstruct all 4,096 versions in a new process from the exact published
prefix, including every ordered state, range, wire and Gray Paper root.
These exits supplement the resumed publication syscall cases.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/storage/live_runs.py --level 3
python3 -B verification/storage/resume_faults.py --level 3 --large
python3 -B verification/storage/resume.py --level 3 --large \
  --tiny build/incremental-tiny --full build/incremental-full
python3 -B verification/storage/resume_counts.py --large \
  --tiny build/incremental-tiny --full build/incremental-full
```

Omit `--large` on the resume drivers to check the default profile.
Both builds check the exact sort capacity and one position beyond it.

#### Live workspace on Darwin arm64

The measured handle grows by 16,720 bytes. That includes 16,432 bytes
of runs, staging and counters and 288 bytes of adapter, owner bindings,
tip, probe count and padding. No separate heap allocation is needed
for the permutation. Recovered keys remain pinned alongside new targets.

| Named buffers in bytes at capacity | Default | Large |
| --- | ---: | ---: |
| Handle | 848 | 17,568 |
| Locations and targets | 164,864 | 659,456 |
| Handle plus locations and targets | 165,712 | 677,024 |
| Fresh writer with shared scratch and path | 23,463,912 | 23,975,224 |
| Resumed writer including packed keys | 23,496,680 | 24,106,296 |
| Including admission inputs and counters | 23,670,086 | 24,798,870 |

These budgets use the same 4 MiB transaction, 8 MiB caller path,
65,536 cells of 160 bytes, 4,096 edits of 56 bytes and 152-byte path
descriptor. Admission adds 169 bytes per accepted row, a 97-byte
identity, 213-byte tip and five 64-bit results. The owner must bound
path storage across appends. These totals exclude host oracles, views,
allocator overhead, stack and OS buffers.

The full live handle overlaps the admission sort. Its temporary order
and merge array use 4,120 bytes by default or 16,408 bytes in the large
build including the 24-byte descriptor. They are part of the stack
footprint. A separate local probe called native resume three times per
profile and level on the corresponding synthetic prefix at capacity.
Each call used a fresh 2 MiB page-aligned pthread stack filled with
0xA5. After join, the distance from the highest address to the first
changed byte from the low end was identical across the three trials.

| Observed touched stack in bytes | Default | Large |
| --- | ---: | ---: |
| -O0 | 140,400 | 146,544 |
| -O3 | 72,424 | 78,568 |

This high-water observation includes the thread wrapper and system
calls. Untouched reserved bytes and stores equal to the fill byte can
escape the probe. It does not bound other trie shapes or measure RSS.

### Exact acknowledged reopen

Run `verification/storage/owner_reopen.py --level 3` with the same
`--tiny`, `--full` and optional `--large` inputs as the resume driver.
This private reader requires the 97-byte store identity and the exact
282-byte RXO1 retained independently after successful publication.
The checksum alone cannot establish trust. Rolling back that independent
input along with the store is outside this model. Admission assumes
private directories, cooperative locking and disjoint caller buffers.

Bound the receipt length, seal, slot and nonzero generation before
allocating from it. Under the existing journal gate repeat these checks,
match the actual receipt and tip byte for byte and verify the identity.
Read only the selected RXV1 into a bounded buffer. Check its exact length
and whole-file digest before interpreting even the first row. Copy rows
from that snapshot while checking contiguous offsets and lengths through
the exact tip end. Missing or inconsistent evidence fails closed. The
existing manifest-backed pair reader retains its missing-cache fallback.

Ordinary ordered admission still verifies the journal chain, exact EOF,
immutable inserts, values, parent links, checkpoint paths, wires and GP
roots. This assumes the owner's original acceptance of the signed inputs.
The reader does no new signature validation. Its full index leaves no
append capacity. Keep the gate until reader close. No file is published,
truncated or repaired.

For N versions the catalog costs 217 + 177N bytes and unpacked rows
another 169N during admission. The retained index uses 161N bytes for
locations and targets plus 32N key bytes and the profile handle. Add
4 MiB transaction and 8 MiB path scratch, 65,536 cells, 4,096 edits
and five 64-bit counters, excluding stack, allocator and host oracle.
The independent history input is constant size. Internal storage and
catalog hashing and unpacking remain linear. Admission still reads the
whole journal, sorts keys in O(N log N), and reconstructs every state
with bounded ancestor replay on branch switches. The optional live
runs also rebuild from all N rows.

### One acknowledged checkpoint

`verification/storage/owner_checkpoint.xlls` is a private native
experiment on stopped fixtures in trusted private directories. The
caller retains the same independent 1,075-byte intent through reply
loss, together with the exact accepted RXD1 bytes. It contains the
97-byte identity, prior RXO1, inactive expectation, intended RXT1,
169-byte accepted row and 32-byte parent root. The inactive expectation
is either an independent earlier RXO1 for the other slot or 282 zero
bytes explicitly asserting that slot was never provisioned. Missing
local files cannot establish this assertion. The caller provides a
fresh zeroed trial workspace, a disjoint receipt output and a borrowed
parent directory. Only a successful return releases the receipt.

The native entry validates the raw identity mode, takes the stable
journal gate, opens the owner and checks all three pending paths.
Only ENOENT proves absence. Throughout, the prior selected slot must
remain intact. The verifier authenticates its bounded catalog, checks
the prior header in full ordered replay, verifies each reconstructed
state and stages exactly one depth-zero checkpoint in memory. Its
parent hash and prior root must match the signed wire and the actual
depth-seven parent, even on a different fork. For an existing successor
it also compares the exact staged header and payload at the prior end.
The previous stale catalog is reconstructed from the verified prefix
and the earlier authenticated header.

| Exact journal tip and EOF | Receipt | Other slot | Permitted publication |
| --- | --- | --- | --- |
| Prior | Prior | Expected inactive | Append once, replace tip, catalog and receipt |
| Successor | Prior | Expected inactive | Replace catalog and receipt |
| Successor | Prior | Exact successor | Replace receipt |
| Successor | Successor | Exact successor | None |

Every other combination refuses before publication. In particular any
old-tip tail, even the complete intended append, or any existing
`db/pending`, `db/rxv.pending` or `owner/rxv.pending` strands the
fixture. There is no truncation, unlink or repair. A failed operation
can leave such evidence. Retries repeat log sync, then tip, catalog
and receipt file and directory barriers in order. New files are
exclusively created, synced and closed before rename. Final readback
repeats classification under the gate. The owner closes before the
journal descriptors and the gate closes last.

The fixed workspace (24,214,304 bytes on the tested arm64 build)
supports at most 1,024 total rows including the
successor. It holds three bounded catalogs, unpacked rows, the replay
index, targets, keys and the existing replay buffers. Successful calls
perform two full verifications. Python only provisions fixtures, injects
faults and compares outcomes against the external oracle. Run
`owner_checkpoint.py --level 3` with optional signed `--tiny` captures
and `owner_checkpoint_faults.py --level 3` from the verification
directory, repeating with level 0. Process death and reported syscall
failures exercise recovery decisions without simulating device power loss.

### Read-only suffix reconstruction

`verification/storage/owner_suffix.py` compares a native reconstruction
against a separately generated accepted catalog. Its worker receives a
single independently trusted 636-byte RXU1 value as history evidence.
No local file can replace it. The owner on disk must equal its embedded
base receipt, and that receipt must select the exact original catalog.
The journal and tip may have advanced to the independently accepted
final tip. This private input has no durable writer.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII RXU1 |
| 4 | 97 | Store identity with raw mode zero |
| 101 | 282 | Entire base RXO1 including slot and seal |
| 383 | 213 | Exact final RXT1 |
| 596 | 8 | Little-endian unsigned suffix count k |
| 604 | 32 | Ordered commitment Ck |

Use BLAKE2b-256 over concatenated fields. Strings have no terminator.
C0 hashes `RXU1/base`, the identity and the complete base receipt
(388 bytes total). For i from 1 through k, Ci hashes `RXU1/row`,
the previous commitment, LE64(i) and the exact 177-byte chronological
RXV1 row (225 bytes total). With k zero the final tip must equal the
base tip and the commitment must equal C0. There is no independent
trust in a checksum supplied by the store.

The native entry uses fixed buffers for 1,024 total rows and checks
the remaining capacity before adding k. Under the stable gate it
verifies the selected base snapshot, exact EOF, full transaction chain
including the base header and unique insertion keys. It reads each
suffix value into bounded scratch and compares the digest from replay
before decoding RXD1. The key supplies the accepted header identity.
The separate wire digest covers the complete wire. Only after matching
Ck does it use the frozen additional rows for full parent, stride, wire
and GP verification. The comparison catalog and counters are released
only after checked pin and gate close. There is no fallback or repair.

This experiment still reads the entire journal and rebuilds the ordered
index and every state. Derivation adds k record reads, their exact value
lengths, and k + 1 commitment hashes. Full replay counts include bounded
ancestor restoration on switches. Internal row, catalog and index space
scales with the configured capacity. The external receipt size is fixed.

Both optimization levels produced identical comparison bytes and
operation counts. The arm64 workspace was 23,851,112 bytes, excluding
the caller's output and stack. The table separates value reads during
state verification from additional value reads for suffix derivation.
It excludes the initial sequential journal pass and metadata reads.

| Fixture | Base / total | State reads / bytes | Additional reads / bytes |
| --- | ---: | ---: | ---: |
| Fork | 3 / 13 | 24 / 4,144 | 10 / 1,392 |
| Fork, empty suffix | 13 / 13 | 24 / 4,144 | 0 / 0 |
| Capacity | 1 / 1,024 | 1,038 / 142,216 | 1,023 / 139,288 |
| Tiny | 39 / 79 | 88 / 2,709,409 | 40 / 782,558 |
| Full fallback | 3 / 5 | 6 / 4,703,372 | 2 / 65,155 |
| Full ticket | 3 / 5 | 6 / 4,704,572 | 2 / 65,155 |

### Bounded native batch

`verification/storage/owner_batch.xlls` is a private one-shot experiment.
It accepts one independently authorized RXQ1 packet. The external owner
must retain the prior RXU1 and identical outstanding packet through
uncertainty and reply loss. There is no on-disk batch selector. A
different outstanding intent or rollback above the independently
acknowledged floor cannot in general be detected locally.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII RXQ1 |
| 4 | 636 | Prior RXU1 |
| 640 | 636 | Expected final RXU1 with the same identity and base |
| 1,276 | 8 | Unsigned little-endian count m, 1 through 16 |
| 1,284 | 414m | Each accepted row (169), prior root (32) and next RXT1 (213) |
| 1,284 + 414m | Variable | Consecutive RXD1 values in table order |

The caller supplies fresh zeroed scratch and disjoint input and output.
Only the initial copy borrows the input. Check 1,699 through 8,396,516
bytes before copying. The private snapshot must contain exactly the
table and declared lengths, each 1 through 4,194,255 bytes, at most
8 MiB combined. The path has its own 8 MiB bound. Require room for m
after the prior count in 1,024 total rows before addition. Preflight
checks the raw mode, row metadata and value digests, RXD1 envelope,
wire hash, wire parent and prior root, exact intent headers, and final
receipt before publication. For entry i starting at one, extend the
prior commitment at suffix ordinal k + i. The base catalog and its
owner remain unchanged.

Under one stable gate the observed tip determines how many entries j
already committed. Require the exact complete tip and EOF, reverify
the base and the entire observed journal once, check the prior RXU1
boundary, and compare the j outstanding published entries byte for
byte. This includes j = m after a lost reply. Refuse all pending
evidence and any tail. Repeat log sync, tip sync and checked close,
then directory sync before continuation and at final release.

Rebuild sorted runs once per call. Remaining deltas reuse their parent
path or restore up to seven previous records on a switch. Checkpoints
start from the empty map and still verify the signed parent and prior
root. Validate the actual parent, edit stream, GP root and live path
budget per entry. Fence before append, sync the log, exclusively stage
and sync the tip, check close, rename and sync the directory. Read back
the exact new extent and install the new index before continuing.
There is no full prefix verification or catalog rewrite per update.

An invalid late state transition can strand a complete prefix even when
the packet passed preflight. There is no atomic rollback or per-entry
acknowledgment. Old-tip tails and pending files also strand the fixture.
Only a successful final check and checked close with the gate last
release one RXU1. Retry the identical packet after any lost reply.

This experiment performs full recovery on every batch. Repeating
fixed-size batches over a growing chain therefore still incurs at least
quadratic cumulative journal reads. A persistent session would need a
separate lifetime and acknowledgment protocol.

### Private native session across packets

[The session](../verification/storage/owner_session.xlls) keeps the
exclusive journal gate and the admitted index across RXQ1 packets. The
one-shot batch remains a separate oracle. SQLite stays authoritative.
The two entries share four verification helpers with external linkage,
`batch.freeze`, `batch.preflight`, `batch.barriers` and `batch.put`.
Only the one-shot entry calls `batch.locked`. Their bodies are unchanged.
The session splits cold admission before
continuation to check both journal descriptors. It uses the unchanged
`batch.continue` helper with internal linkage. No production interface
is added.

Use a controlled private namespace that is immutable except for the
protocol's own publications. Keep the borrowed parent open and unchanged
until finish or terminal cleanup returns. All writers must cooperate
with the same gate. Exclude outside replacements, links, inode reuse,
descriptor manipulation, fork, concurrent access and aliases to the
owner. The identity observations below leave these assumptions in place.
Damage to untouched history can escape until a read or a new admission.

Allocate one fresh zeroed workspace of `rx_session_size()` bytes at a
stable address. Keep the packet, 636-byte output and ten 64-bit counters
disjoint from each other and the workspace. Never copy, move, reset or
reuse an owner. No reader or view is lent to the caller.

* `rx_session_open` takes the borrowed parent and first packet. It
  performs full admission, including exact recovery of any visible
  prefix of that same intent. Only this call rebuilds the sorted runs.
* `rx_session_submit` requires the entire prior RXU1 to equal the last
  reply. The independent owner must durably advance its floor before
  submitting another packet. The native session cannot establish that
  external durability. It checks the original base owner, pending names,
  exact current tip and EOF under the held gate. Reopen separate log
  descriptions for appending and reading. Keep chronological rows,
  locations, keys, targets and runs in place. Drop path and record
  borrows before the next capture. A first delta or branch switch
  restores the signed parent path. A checkpoint starts empty and still
  checks the signed hash, depth and root of its actual parent.
* Both calls preserve the one-shot per-entry barriers, readback and
  fenced installation. Release one RXU1 only after the final barriers
  and checked closes of the reader, owner directory, log and database
  directory. A failed admitted call consumes the session, attempts all
  cleanup and leaves outputs untouched. The gate closes last once
  acquisition has transferred ownership. If opening the initial log
  fails inside acquisition, the existing helper closes the gate before
  the directory. No publication has begun at that point. A copied,
  nested or expired handle has no cleanup authority.
* `rx_session_finish` consumes the owner and checks the gate close once.
  A failure cannot revoke any acknowledged packet. Never retry a close
  or infer release from an error. Isolate an uncertain owner and require
  fresh exclusive admission before continuing.

Keep the prior RXU1 and exact outstanding packet independently through
reply loss and crashes before durable external advancement. Abandon any
uncertain session. Cold-open the identical intent, including when every
entry is already visible. After durable advancement use the new floor.
Partial publication, stranded evidence and refusal rules are unchanged.

The 1,024-row and one-shot packet and scratch limits still apply. Warm
work includes the new transaction extents, up to seven predecessor
records per entry and fixed-size metadata checks. Search across runs
costs O(log² N) comparisons. A carry may move O(N) positions, amortized
O(log N) per insert. No warm step copies the full index. The last three
counters report predecessor reads, new entries and run position stores.
The first seven admission counters are zero on warm success.

Run [the untimed driver](../verification/storage/owner_session.py) with
`--level 0` and `--level 3`, adding `--tiny` and `--full` capture paths
for signed histories. Use `--oracle-source` to compile the original #733
source with its sibling includes in a separate image. The driver compares
identical packets on separate stores,
then checks full suffix recovery and every fork after release. A
disposable image counts bytes returned by reads independently of the
session counters and loses the real gate close result after multiple
acknowledgments. This is a process-level check only.

#### Observed file identities

[The native checks](../verification/storage/owner_identity.xlls) compare
the borrowed parent descriptor, both directories, the held lock and both
journal opens. The parent has no independent pathname. Check its
directory type with `fstat`, then resolve `db` and `owner` underneath it.
Use the checked `db` for `lock` and `log`. For each named object, require
successful `fstat` and `fstatat` with `AT_SYMLINK_NOFOLLOW` while open.
Require matching device and inode, expected masked type, three distinct
directories and distinct lock and log files. Require a single link on
both views of each regular file. Separate opens maintain independent
journal offsets.

Capture provisional identities before continuation. Compare the reader
as soon as its pin is available, including on an already complete retry.
Warm packets must match the initial successful observation. Repeat all
comparisons after final barriers while every descriptor remains open.
Retain the original identities only after all packet closes succeed.
Any mismatch or metadata error consumes the session without a reply.
A failed final comparison can leave the entire packet durable. The tip
is deliberately replaced and still checked by its complete bytes.

A changed identity can expose even a byte-identical replacement. These
observations cannot detect inode reuse after the last close or guarantee
that names stay fixed between checks. They cannot exclude a second
writer through a replaced gate or repair the namespace.

Run [the untimed identity controls](../verification/storage/owner_identity.py)
at `--level 0` and `--level 3`. A disposable image interrupts each
metadata call on fresh, lost-reply and warm packets. The driver also
substitutes reader and writer metadata independently and holds original
objects through controlled name changes, including missing lock and log
names. It restores trusted fixtures
before retrying the identical packet with a new owner.

#### Session interruptions

Run [the offline fault driver](../verification/storage/owner_session_faults.py)
with `--level 0` and `--level 3`. Only a disposable expanded image
redirects publication operations. A separate clean session image checks
recovery. The synthetic fork starts with a three-row base and five
committed rows. Acknowledging the sixth row precedes a warm six-entry
packet spanning a run carry and a checkpoint. The next packet restores
the other sibling.

Compare each failure against independently predicted log, tip and pending
bytes. A complete prefix permits only cold admission with the retained
intent. An old-tip tail or pending file remains untouched. At the carry
from seven to eight positions the test checks a single store, the
remaining old positions, the fence and the old count and header before
failing the disposable caller. Sweep close and fsync results separately
from Darwin's additional device flush.

The parent models the caller's independent floor and outstanding packet
outside the worker and its store. Losing a reply or failing to record
a delivered reply requires retrying the same packet. After recording the
new floor there may be no authorized intent. A separate authorization
must precede the next dispatch. These process exits exercise recovery
decisions without establishing controller durability or power-loss
behavior.

#### Signed Tiny sessions

Run `python3 -B verification/storage/owner_tiny.py build/admit3 --level 0`
and repeat with `--level 3` on the accepted Tiny STF captures. The
[driver](../verification/storage/owner_tiny.py) pins the manifest, checks
the capture files and derives stride-eight records from actual parents.
The combined fork check collapses identical inputs to one anchor and
998 new versions. The eight isolated stores each start with a durable
anchor. Six families contribute 100 transitions each and two contribute
200 each. All 1,000 packets must insert one new version apiece.

A single trusted caller controls a separate private witness directory.
It compares the persisted floor with the packet's prior RXU1, installs
the full RXQ1 before dispatch and replaces it with the verified successor
before counting an acknowledgment. Both replacements use the file and
directory barriers. The caller excludes interleaving and substitution
and binds the expected successor to the outstanding intent. The cut
controls retry retained bytes on either side of the final store response.
A damaged final packet remains outstanding. These are protocol checks
under cooperative ownership, without a power-loss simulation.

After checked finish, compare the complete journal, tip and unchanged
base files. A fresh reader per store admits the final floor and walks
every version in reverse order, including each anchor. Compare the wire,
GP root, ordered map and inclusive ranges against the capture, including
singleton and empty selections. This driver collects no timings.

#### One acknowledgment per Tiny transition

Run the offline correctness panel with
`python3 -B verification/storage/comparison.py build/admit3 --output build/check0 --level 0`
and repeat with a fresh output directory and `--level 3`. Use the same
pinned SQLite object and accepted manifest as the signed session driver.
The untimed panel challenges checkpoint ancestry, malformed commits and
an extra SQLite key. SQLite remains authoritative. No production path
uses the witness or accepts these verification receipts.

Only for the authorized local comparison, append `--measure` to an
optimized invocation with a fresh output directory. Keep the entire
directory, including the native image, plan, immutable packet inputs and
raw samples. Use `python3 -B verification/storage/comparison_report.py DIR`
to reduce a completed cycle. Stop on any failure. Preserve incomplete
output without replacing individual observations.

Each of the six permutations runs all three adapters. One arm in a round
covers eight independent family stores in sorted order. The 18 arm runs
use 144 fresh ingestion processes and 18,000 new commits. Every family
starts from its own durable anchor and external RXU1. Input preparation,
seed creation, process startup, borrowed directory descriptors, buffer
allocation and packet staging are outside the clock. The ingestion
interval spans the first intent through checked finish, including loop
overhead and gaps. Add the eight intervals for the arm total.

Each sample spans the prior-floor check and durable RXQ1 installation,
engine dispatch and checked outcome, then durable RXU1 replacement.
The two witness operations are common protocol overhead. Engine time
includes the adapter call, packet validation and necessary copies. The
first commit includes opening and admitting the anchor. Separate eight
first commits from 992 steady commits. Record native admission reads and
ancestor restores separately. SQLite and the resident journal retain the
verified path until checkpoint reset. Both preflight the wire's parent
and root against that path before committing, including checkpoint edges.
An ordinary adapter uses one disjoint copy of the record in its path.
The session expires packet scratch and restores the required ancestors.

SQLite reopens its preseeded database with FULL and fullfsync. Its
immutable insert must change exactly one row and commit. RXU1 is the
external logical history receipt derived from the accepted packet.
SQLite has no native RXT1. The resident adapter also checks its exact
journal head and index count. The incremental session returns its own
verified receipt and physical write count. The comparison matches
acknowledgment boundaries without assuming equivalent repair guarantees.

On the same completed store, separate fresh processes run ordinary open,
full admission and independent verification in that order. OS caches may
be warm. Both read intervals start with the same external floor check.
Ordinary open includes mandatory journal replay and session validation.
Full admission verifies every expected signed version, including SQLite
population and journal bounds. Reuse mandatory session replay. Report
cumulative time to readiness and to the first materialized ordered view
of the last depth-seven target, checking each target-path record.
The final untimed worker compares every wire, map, root and range to
signed captures. All phases require checked close.

Raw stamps contain monotonic wall and process CPU nanoseconds. Each
ingest sample records start, installed intent, checked engine response,
durable floor, restored ancestor count, physical inserts, packet length
and initial admission reads. Use nearest ranks (ceiling of fraction times
count), maxima and within-round numerator / denominator ratios on raw
values. Process peak RSS in bytes includes the interpreter, staged inputs,
preallocated scratch and idle buffers. Report the largest family peak,
alongside allocation sizes. Process write deltas around each phase use
Darwin proc_pid_rusage or Linux write_bytes, with null for unavailable
counters. These include the common witness during ingestion and may
reflect delayed writeback. Report cumulative intent and floor payload
bytes separately from final logical file lengths and physical I/O.
