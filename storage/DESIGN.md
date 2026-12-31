<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Versioned storage proposal (#550)

SQLite and [RXB1](README.md) remain the working reference. This proposal
defines observable behavior before choosing a file format. Native modules
use xllc, upstream `lib:*` and project `rx-*` imports.

## Read and write contracts

- **trie-db** opens a posterior view by chain, profile and signed block
  hash, checking the expected posterior root. The header itself commits to
  the parent state. Siblings may share a root and still have different
  ancestry. An unavailable version, a mismatched root and an I/O failure
  must be distinguishable from a successful empty scan.
- Pin one immutable version until explicit release. Seek the first
  unsigned lexicographic 31-byte key at or above the lower bound. Iterate
  through the inclusive upper bound without incrementing it. Reject inverted
  bounds. A point read distinguishes present empty bytes from absence.
  Borrowed entries and proof material expire on release. No cursor may
  follow a new head during a scan.
- For CE 129 (#547), expose paths on that same version for arbitrary keys,
  including a missing start and the last key actually returned. Preserve
  the terminal divergent leaf or empty subtree. The protocol layer selects
  the response prefix, handles byte limits and the single-pair exception,
  and defines wire proofs. Under the local empty-response policy, supply
  only the start path. Require proof the whole interval is empty. A missing
  start alone cannot exclude a hidden intersecting sibling. Decline if
  incomplete or over budget.
- Prepare sorted unique puts and deletions against an explicit parent.
  Reject conflicting edits, validate the resulting commitment and preserve
  parent and sibling views on failure. The [v0.8.1 trie](../trie/README.md)
  is the oracle for every node and root. Keep full child identities available
  when building paths because branch encoding masks a bit of the left child.
- **block-db** appends exact signed bytes and transition facts. Index by
  signed hash, parent and slot with multiple children per parent and
  multiple hashes per slot. Canonical selection is versioned separately.
  Index rebuilds use committed extents only.
- **Light storage** opens under a distinct database identity, bound to
  chain, profile, mode and schema. Retain trusted headers and verified
  witnesses by root. Return present, proven absent or unknown. Eviction
  can turn a known answer into unknown. Reject incompatible opens before
  writing. Share checked I/O and recovery primitives where contracts agree.
  Defer a general KV API until multiple consumers need it.

## Exact historical queries (#561)

The query layer obtains chain identity, best and finalized targets, slots
and posterior roots from one pinned catalog generation. Resolve a request
by exact signed header hash within that chain and profile. Check the
posterior root against the catalog and any caller expectation before
opening the view. Report observed heads and finality as of that generation.
A head move cannot retarget an open read. Two siblings may share a root.

The catalog resolver is future work. It must preserve the following
distinctions independently of the transport.

| Observation | Result |
| --- | --- |
| No local record of this hash | Unknown target |
| Known target with recorded state retirement | Pruned state, even if the block survives |
| Missing verified light coverage | Unknown value due to missing evidence |
| Complete view lacks key or verified witness excludes it | Absent |
| Present with zero length | Present empty value |
| Requested root conflicts with catalog or continuation | Stale or mismatched target |
| Pin budget exhausted | Busy |
| Missing data still marked live, corruption or I/O error | Read failure |

Keep retirement metadata if a pruned result must remain distinguishable.
Never infer pruning solely from a failed read. Never substitute a newer
target. Light coverage gaps cannot be compared as full maps.

For two already resolved full views, [`@view.diff`](diff.xlls) compares
the inclusive interval in key order. It reports old and new presence and
borrowed values for each difference. This is a net comparison across any
pair of versions, including forks. It cannot reveal intermediate edits
that cancel out. It performs two range seeks, then charges each union key
once and both values in full before comparison, including unchanged rows.
The key limit, logical byte limit and caller's output capacity are
independent. At most one extra candidate's key and lengths are inspected.
The caller separately budgets serialization, lookup and view preparation.

When `more` is set, `next` is the first unprocessed key, inclusive.
An empty page can have more work. If `scanned` is zero with more work,
report insufficient budget or increase the limit within policy. Retrying
unchanged limits would stall. Bind continuation to chain, profile, both
hashes and roots, direction and original bounds. Copy bounded results,
release both pins before waiting on a client and reacquire by those
identities for each continuation. On cancellation, timeout or failure,
discard partial output and release the pins. No storage handle crosses
the protocol boundary.

## Publication and recovery

One writer checks the expected generation under exclusive ownership.
Stage immutable state, block extents, indexes, selected heads, hard finality,
evidence and signing journal changes under one generation. A reservation
must be durable before invoking a signer, and a verified completed signature must be
durable before release. Either operation can publish a journal-only update
referencing unchanged roots. Recheck conflicts on every retry.

1. Write and validate all dependencies. Handle short writes. Flush data
   and metadata to stable storage, including new directory entries.
2. Publish one checksummed commit record binding the generation, prior
   generation, identity and all referenced extents and roots. Preserve
   previous data until publication is durable. Require a hard synchronization
   barrier for the record and any namespace changes before visibility or
   acknowledgement. Refuse durable mode where the host cannot provide it.
3. On uncertain publication, fence writers and signing until reopen.
   Recovery must distinguish an unpublished tail from damage to committed
   data. Ignore only demonstrably unpublished bytes. Validate all committed
   references before serving. Fail closed on ambiguity, corruption or missing
   safety history. Rolling back an acknowledged signing decision is unsafe.
   Checksums alone cannot detect malicious replacement or whole-store rollback.

| Crash point | Required result after reopen |
| --- | --- |
| Before publication, including dependency sync | Prior generation, discard only proven staging data |
| Commit write or barrier in flight | Entire prior or new generation if unambiguous, otherwise fence |
| After durable commit, before acknowledgement | New generation, retry by checking durable intent |
| After reservation, before verified completion | Keep reservation, prohibit conflicting signatures |
| After completion, before release | Recover the verified signature for the same intent |
| During reclamation | Preserve all reachable data and acknowledged safety history |

Readers pin generations. The writer owns dirty pages privately. Cache only
validated immutable pages keyed by store and immutable allocation identity.
Charge pinned pages to a bounded budget and report exhaustion. Reclaim an
extent only after a durable retirement decision and after all readers and
retained versions referencing it have gone away, including across processes.

## Retention and migration

For a recent block window of W slots ending at finalized slot F, retain
slots greater than F minus W and all newer forks, saturating at genesis
when W exceeds F. Derive W for seven days from the profile slot duration.
Archive mode retains every accepted block. State history has its own policy.
Protect active heads, replay anchors, unresolved forks, finality dependencies,
validator obligations, audit and dispute evidence regardless of age.
Keep permanent safety records independently. Custody shards follow their
own deadlines and holds. Reclamation follows the union of live references.

Import a consistent SQLite snapshot into a fresh destination offline.
Verify identity, block hashes, ancestry, roots, heads, finality, journals,
evidence and obligations against the source after reopen. Abort on missing
dependencies. Keep the source intact. Require separate cutover review and
exclusive signing ownership. A stale source cannot resume signing after
the destination advances without reconciling all safety records.

## Experiments before layout selection

The [merklization article](https://paragraph.com/@sovlabs/nearly-optimal-state-merklization)
and [NOMT specification](https://github.com/thrumdev/nomt/blob/master/docs/nomt_specification.md)
suggest grouping several binary levels by prefix and caching upper levels.
Compare sparse and dense groups with separate large values against the
same ordered changes on SQLite. Measure occupancy and path reads on long
shared prefixes before choosing group depth. Follow the
[storage notes](https://github.com/jacogr/ragnarok/blob/master/docs/design/state-storage.md)
on separating commitments, physical layout and retained versions.

Run Tiny and representative Full workloads at -O0 and -O3 outside PR checks.
Include empty and missing values, 32/33-byte boundaries, many tiny edits,
large values, random reads, range proofs and sibling forks. Compare full
rebuilds and incremental roots at each step. Report CPU, peak memory, disk
growth, physical bytes written per logical change and cold/warm latency
distributions including sync. Inject crashes around every write and barrier,
short writes, disk exhaustion, damaged records and failed sync. Reopen real
files and check the whole generation, including signing safety. Exercise
migration interruption, replay and pruning with pinned readers.

## Tiny payload baseline

Run the offline measurement from the repository root with a local
[pinned vector checkout](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
containing all eight Tiny trace families.

```sh
python3 -B verification/storage/payload.py build/vectors
```

The script authenticates JSON and binary manifests, checks genesis and
pre/post continuity, separates the signed block from both raw states and
reapplies each map difference. It trusts pinned roots without executing
blocks. Excluding genesis, the 1,000 steps yield 10,679 puts and 888 deletes.

| Payload | Bytes |
| --- | ---: |
| Full posterior maps | 891,334,044 |
| Changes | 10,075,235 |
| Signed blocks | 6,809,939 |

Both map estimates include the 32-byte posterior root and a natural entry
count. Each entry has a 31-byte key, natural value length and value bytes.
Changes include only new or replaced entries followed by a natural deletion
count and deleted keys. These logical sizes exclude physical record framing,
indexes, trie nodes, journal traffic, compaction and synchronization costs.
Measure actual writes separately before drawing conclusions about disk use.

## Prefix packing experiment

Run the offline model against the same pinned JSON traces as the payload
baseline. No database or native build is needed.

```sh
python3 -B verification/storage/test_packing.py
python3 -B verification/storage/packing.py build/vectors
```

The model independently rebuilds each v0.8.1 posterior root, checks it
against the fixture and compares all 64-byte nodes by binary path. Compare
positions even outside edited paths. Splitting a singleton can move the
original leaf into a different group from the inserted key.

The regression builds complete node maps bottom up from unique prefixes.
It compares logical group contents, including vacated slots and retired
groups, across splits and inverse deletions. A retired group does not
imply a reusable physical page when other groups share that page.

Group roots occur at depths divisible by the group height, starting at
zero. A dense group has 2^height minus one slots. A sparse group charges
64 bytes for a hypothetical header and 64 bytes per occupied slot. Pack
changed surviving groups in depth then prefix order into 4,096-byte pages.
Start a new page when a group does not fit. Close the last page at every
transition. Count retired groups separately without charging a write.
The full rewrite column applies the same packing to every posterior group.

| Levels | Changed groups | Retired groups | Sparse bytes before rounding | Changed pages | Full rewrite pages |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 16,860 | 1,069 | 6,810,112 | 2,233 | 10,301 |
| 5 | 11,258 | 928 | 7,463,616 | 2,407 | 10,288 |
| 6 | 11,008 | 507 | 8,654,784 | 2,738 | 9,881 |

The 1,000 Tiny transitions favor smaller groups for changed pages. Larger
batches can reverse that ordering. For 512 replacements among 4,096
deterministic high-entropy keys, the model needs 94, 90 and 99 pages
respectively. With a fixed 24-byte prefix, those counts become 98, 131
and 103. The script also varies the prefix and batch size independently.

These counts exclude separate value bytes, indexes, allocation metadata,
retirement records, durable publication and compaction. The model assumes
groups can move freely. A layout decision also needs measured read costs,
write traffic and reclamation with pinned versions.

## SQLite checkpoint comparison

Run this offline benchmark with the same local vectors. Each invocation
creates a fresh temporary database under `build/` and removes it on exit.
Allow space for the full-map arm (about 900 MB plus transient files).

```sh
make setup
make storage-sqlite
python3 -B verification/storage/test_checkpoint.py
python3 -B verification/storage/checkpoint.py build/vectors --stride 1
python3 -B verification/storage/checkpoint.py build/vectors --stride 8
python3 -B verification/storage/checkpoint.py build/vectors --stride 32
python3 -B verification/storage/checkpoint.py build/vectors --stride 128
```

For stride N, each family stores complete maps at posterior steps 1,
1 + N, 1 + 2N and so on. The schedule restarts at step 1 for each family
and excludes genesis. Other records use the baseline change payload.
Each record has an eight-byte ordinal key. The pinned
native SQLite adapter opens, commits one record and closes for each step.
The workload omits block bodies, fork indexes, signing records, trie pages
and pruning. It does not measure the complete RXB1 admission path.

The host Python SQLite reader reopens the file read-only and checks each
payload digest before timed reads. This warms caches. In a fixed shuffled
order, it reconstructs all 1,000 targets independently and checks each
root against the pinned fixture using the native -O3 trie. There is no
cold-cache control. Record the reported reader version and platform when
comparing runs. Repeat in different orders to check timing variability.

| Output | Interpretation |
| --- | --- |
| `payload_bytes`, `file_bytes` | Logical payload sum and closed file length |
| `process_write_bytes` | Process-attributed writes during the store phase, including fixture processing, or null if unavailable |
| `replayed_deltas`, `payload_bytes_read` | Total changes replayed and bytes fetched during shuffled reads |
| `commit_ns` | Median and p95 for open, transaction and close, excluding payload construction |
| `read_ns`, `read_with_root_ns` | Median and p95 for fetch and Python reconstruction, then inclusive of native root verification |
| `peak_rss_native_units` | Whole Python process high-water mark including fixture parsing and native libraries, in bytes on Darwin or KiB on Linux |

Process write counters use Darwin `proc_pid_rusage` or Linux
`/proc/self/io`. They measure OS accounting, which can include journal and
metadata traffic and varies by filesystem. They cannot establish SSD
media writes. Compare repeated measurements on the same host before
choosing candidate intervals for a fork-aware backend.

## Experimental sparse group codec

[`group.xlls`](group.xlls) exercises the four-level arm of the packing
model in caller-owned buffers. It has no database identity or durability
contract. A group is one independently bounded record within a prospective
page. It occupies 128 to 1,024 bytes.

| Offset | Meaning |
| ---: | --- |
| 0 | 31-byte MSB-first group prefix with zero suffix |
| 31 | Bit depth, a multiple of four from 0 through 248 |
| 32 | Little-endian 16-bit occupancy mask, bit zero clear and bit one set |
| 34 | 30 reserved zero bytes |
| 64 | Exact 64-byte Gray Paper nodes in ascending occupied slot order |

The root has slot 1. Children of slot i have slots 2i and 2i + 1.
Slots 8 through 15 end the group. A branch there carries its original
encoded child identities. A leaf retains its complete key and inline
payload or digest. Only occupied slots contribute bytes. The encoding
does not depend on host struct padding.

Encoding requires a disjoint destination. Decoding consumes exactly one
record and preserves the destination on failure. Both check prefix and
leaf placement, embedded padding, reachability and all branch links
inside the group. Local validation alone cannot authenticate a subtree.
Opening a complete version must additionally verify links across groups,
external values, the expected posterior root and the selected block.
Neither the header nor four-level grouping is a stable disk format.

## Building an experimental image

[`@pages.build`](pages.xlls) takes a live ordered full view, caller-owned
scratch and two independent output buffers. Keep all buffers disjoint from
each other, the view and the output descriptor. Supply one group and one
64-bit order index per occupied four-level prefix. Insufficient capacity
fails without replacing the descriptor. Discard scratch and both buffer
contents on failure.

The builder reconstructs the trie and checks its root against the view.
It visits groups left first, then stably orders them by depth. Each group
goes into the current 4,096-byte page if it fits. The remaining bytes of
each page are zero. The separate value buffer contains only values longer
than 32 bytes, in ascending key order. Each record consists of its 31-byte
key, natural length and complete value. Empty state uses no pages or values.
The image borrows only the two populated buffers. Releasing the view and
reusing the group and order scratch cannot change it.

This experiment rebuilds all groups. It does not publish to disk. A reader
must validate the complete image against an independently supplied target
before trusting lookups.

## Reproducing the native page comparison

Run the offline comparison from the repository root with the pinned trace
directory used for the payload baseline.

```sh
python3 -B verification/storage/pages.py build/vectors --level 0
python3 -B verification/storage/pages.py build/vectors --level 3
```

The Python reference checks every posterior against its pinned root,
encodes each group from binary path strings and constructs the entire
image independently of the native builder. The native codec must reproduce
each reference record exactly. The builder receives exact capacities.
Compare both output buffers byte for byte, including page slack. An empty
map, a dense group and all 248 possible first differing key bits run before
the corpus and are excluded from its totals.

Across 1,000 posterior maps, each run covers 485,528 nodes in 120,445
groups, 10,301 complete pages and 888,521,962 external record bytes.
These are full rebuilds. The comparison measures neither incremental
writes nor durable storage traffic.

## Opening an experimental image

[`@index.open`](pageindex.xlls) accepts a signed header hash and expected
posterior root from the caller's trusted target, an immutable image, one
link per group and one entry per external value. The caller authenticates
the target itself. Two signed blocks can share the same state bytes.

Opening checks page boundaries, zero slack, next-fit packing and external
key order. Starting at the root, each bottom branch claims its children
in depth and prefix order. Recompute the branch using the full child
identities, including the masked bit on the left. Require all groups
to be reachable, every long value to match its leaf and the root to
match the target. An empty image has the zero root.

Link and entry storage must be disjoint from each other, the inputs,
the destination and any other live index. Failure preserves the output
descriptor but invalidates scratch. On success keep both buffers and
both directories immutable until `@index.release`. Neither the builder
nor its working storage is needed for opening.

## Indexed point and path reads

[`@index.get` and `@index.path`](pageread.xlls) require a live checked
index. Both return a presence bit independent of the value length. A
missing slot, missing boundary child or divergent leaf proves absence.
A released index fails. Values borrow the authenticated page or external
stream until release.

For paths, supply disjoint storage for up to 249 raw nodes. A successful
path includes the terminal leaf, even when divergent. An empty child adds
no node. Discard partial path bytes on failure. The reported counts refer
to traversed nodes, groups and distinct logical trie pages. External value
reads, directory accesses and OS cache behavior are separate costs.

The same commands reopen the generated buffers with fresh directories.
Every stored value is read by key. Each label also selects a deterministic
boundary key for raw path comparison with the reference node map. The
pinned corpus contributes 149,387 point reads, 492 present paths and 508
absent paths at each optimization level.

## Resident point and path measurements

Run `python3 -B verification/storage/pagecost.py build/vectors --level 3`
and repeat with `--level 0`. The two native handles refer to the same
verified posterior. A digest of the fixture path seeds the requests and
labels the synthetic handles. It does not authenticate a signed block.

Each target supplies two sampled present keys and two absent keys. A
point batch repeats those four keys 16 times. A path batch requests the
four keys once. Alternate the first implementation by target. Measure a
single host call per batch, including native iteration, then check every
presence and length or every raw path byte outside the timer. Point reads
borrow payloads without copying. Paths write to separate caller buffers.
The flat reference reconstructs siblings from the map for each path.

The reported median and p95 are over 1,000 per-target batch means in
nanoseconds. The page counters sum logical trie page visits over all
requests. The comparison excludes image construction, admission, SQLite,
I/O, output allocation and wire framing. It describes resident data with
no CPU-cache flush.

The resident harness independently packs reference prefixes, maps each
raw path to distinct pages and checks every native count outside timing.
Before the sweep it injects a zero visit count for a known singleton hit
in both modes and requires each mismatch to fail.

## Matched historical reads

After `make storage-sqlite`, run each arm separately at both optimization
levels. Use the same host, pinned corpus and build for a comparison.

```sh
python3 -B verification/storage/pagehistory.py build/vectors --level 3 --pages
python3 -B verification/storage/pagehistory.py build/vectors --level 3 --stride 1
python3 -B verification/storage/pagehistory.py build/vectors --level 3 --stride 32
```

All arms use the checkpoint experiment's pinned SQLite writer, transaction
settings, one commit per ordinal and final close. The writer remains at
-O3. The selected level controls native image building and read admission.
The page arm stores full images with a benchmark-only envelope containing
the root, group count, external count and page byte length. It measures
checked source admission plus full building in `checked_build_ns`, excluding
host preparation, capacity prediction and envelope assembly. Commit timing
is separate from construction. The flat arms store the original checkpoint
and change payloads. Compare process-attributed writes to the common
`logical_delta_bytes` denominator. Process peak memory includes reference
generation, snapshots and Python data structures.

Each run reopens the closed database once with host SQLite, verifies all
stored payload digests, then shuffles the 1,000 targets with the same seed.
`ready_ns` starts before lookup and ends when the pinned view is usable.
It includes host decoding or replay, buffer preparation and admission.
`admission_ns` covers the final handle construction including scratch
allocation and native verification. The page index checks all group links
and external digests. The flat view checks order and rebuilds the root.
Neither timer includes the initial session reopen, digest preflight or
release. This is a warmed historical read workload.

The page arm also compares complete reference group records and external
values against each immediate parent, including genesis. It reports
unrounded changed group bytes, whole pages after next-fit packing, changed
external record bytes and retirement counts. These logical estimates omit
retirement traffic, indexing and publication. Only the complete images
are actually written to SQLite. This experiment does not implement a
durable incremental writer.

### Retained sibling experiment

Run `python3 -B verification/storage/pagesiblings.py build/vectors --level 3`
and repeat at level 0. Pair each posterior with an alternate single edit
to its parent at the first changed key (or a deterministic probe if
unchanged). Alternate between 32 and 33 bytes at the embedding boundary.
Identities and alternate states are synthetic. No fork validity is implied.

Hold the parent and both children concurrently. Check the probe's exact
value or absence and raw path, overwrite the released child's backing
streams and recheck both survivors. Repeat after releasing the parent.
Alternate the surviving child across steps. Count the two complete images
and their native directories and handles in `sibling_bytes`, including
`alternate_bytes`. These sums span independent trials. The peak covers
one live triple and excludes host allocations and builder scratch. Shared
bytes count equal complete group records and equal keyed external records
once per sibling pair. The buffers remain separate, so the overlap is a
potential saving only. This exercise covers volatile pin lifetime.

## Incremental commitment experiment

`@arena.apply` partitions sorted edits by key bit and rewrites each
affected prefix once. Untouched subtrees keep their indices. Zero denotes
the empty subtree. A leaf may move up after deletion because it carries
the complete key. A remaining branch must stay at the same depth. Store
both full child identities through cell references, preserving the bit
masked in the encoded branch.

This prototype trusts a single writer and initialized in-memory cells.
Use only zero or previously returned root indices from the same arena.
Indices are local handles, with no block identity or ancestry semantics.
Reserve disjoint cell storage, keep the arena and all referenced value
bytes stable, and synchronize readers with publication externally. Each
successful update advances the extent only after matching the expected
posterior root. Failure leaves scratch beyond that extent reusable.
The prototype retains every version until arena disposal. No reclamation,
disk layout or consensus publication is implied.

### Reproducing incremental commitments

Run `python3 -B verification/storage/arena.py build/vectors --level 3`
and repeat at level 0. Alternate native call order on each posterior,
timing full `@trie.root` and incremental `@arena.apply` with expected-root
checks. Inputs, diffing and storage are prepared before timing. Outside
the timer, walk every raw path and leaf in the current and previous
version against the independent map. Retry allocating batches with one
cell too little and check rollback.

The harness reserves 524,288 cells per family. Peak used bytes include
the sentinel. Other cell totals exclude the sentinel and sum independent
families. Retained bytes include genesis and all successfully appended
cells. Retired bytes count cells dropped from the new root but still
held for history. Reuse counts references across transitions. Exclude
borrowed value buffers, failed scratch writes, host objects and resident
memory overhead from cell accounting. These are native in-memory sizes,
independent of modeled packed records and measured SQLite write traffic.

Report host-retained payload lengths separately for genesis, new puts,
retirements and the final reachable maps. Count every put in full even
if the host interns equal byte strings. The arena owns no value buffers.
These logical payload lengths exclude allocator overhead and cell bytes.
