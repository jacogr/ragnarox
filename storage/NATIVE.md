<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Experimental native publication contract (#550)

SQLite remains the reference and default. This is a proposed append-only
backend for the existing [%Store](backend.xlls) transactions. It inherits
the [version and signing rules](DESIGN.md). No compatibility promise or
production signing support applies to experimental stores.

See the [measured results and operational decision](RESULTS.md).

## Ownership and identity

Use one private local directory per store. The owner supplies a unique
32-byte instance ID, the trusted genesis hash, a digest of the complete
canonical profile and a mode (full or light). Bind all four, plus format
version, to every committed generation. Retain the expected identity
outside the database. The application must never open a light database as
a complete state source. Assume a trusted directory and cooperating local
processes. Checksums cover accidental damage. They cannot detect malicious
replacement or rollback of the complete directory and its external anchors.

Creation requires a new directory and exclusive file creation. Initialize
a permanent lock file, empty log and generation-zero tip. Sync files and
the directory, then its parent, before reporting success. An interrupted
create may leave an unusable directory. Never initialize on open, infer an
empty store from missing files or silently recycle a partial creation.

Lock a stable file that is never renamed or removed while the store exists.
Require exclusive ownership across tip validation, generation comparison,
append, sync, replacement and the final namespace barrier. A failed lock
cannot authorize staging. Readers obtain a shared lock while admitting a
generation. They take an immutable, verified copy or pin the exact trusted
committed extent before releasing the lock. No mutable mapping into a
growing file is required. Existing pins retain old bytes through later
commits. This first experiment neither compacts nor reuses committed bytes.

## Immutable transaction log

Each nonempty transaction appends one header and its exact mutation bytes.
Use fixed-width little-endian lengths. Reject overflow, incomplete fields,
unknown flags and trailing data inside a transaction. Preserve operation
order, immutable-insert conflicts and explicit replacements. A successful
write copies key and value bytes before returning. Reads see staged writes.
A failed write poisons the transaction until abort. No-op transactions
need no publication. The existing higher-level writers group all related
records, including block bytes, heads, hard finality and safety journals,
in one transaction. This first backend stores current RXB1 records as supplied.
Incremental cells and grouped images remain independent experiments.

The tip is an exact copy of the last committed header. A header binds
store identity, generation, end offset, previous header checksum and the
digest of this transaction's complete payload. Its checksum covers all
preceding header fields. Generation zero has no log record, zero end,
zero predecessor and the digest of empty bytes. Derive this anchor from
the expected identity. Every successor advances exactly one generation,
starts at the previous end and includes its own header in its end offset.
Do not allow wraparound. Replay checks every link and payload from the
anchor through the exact tip. A syntactically valid candidate alone
cannot authorize publication.

## Commit and recovery

1. Under the exclusive lock, require the current validated tip to match
   the transaction's expected generation and checksum. Reject stale or
   conflicting candidates. Validate staged mutations and dependencies.
2. Remove only a proven unpublished suffix beyond the verified end.
   Append the complete transaction, handling positive short writes,
   interrupted operations and zero progress. Hard-sync the log before any
   tip replacement. I/O failure aborts publication and requires reopen.
3. Exclusively create a staging tip in the same directory. Write all bytes,
   hard-sync and check close. Atomically replace the tip and sync the
   directory. Use host barriers that cover stable media. Refuse durable
   mode when unavailable. Never acknowledge before the final barrier.
4. Fence the session on any uncertain outcome, including a failed barrier
   or ambiguous close. Block new reads, writes, signer calls and signature
   release until a fresh locked reopen verifies the selected generation
   and repeats required barriers. A previously admitted immutable reader
   can finish. Recheck durable intent before retrying an operation.
5. On reopen require the expected identity and complete tip, verify every
   committed byte and rebuild indexes before service. Ignore staging names
   and unreferenced suffixes only after that validation. Never promote a
   staged tip, search backwards for a plausible commit, truncate a damaged
   committed prefix or fall back to another database. Reject tips older
   than a trusted external generation floor or at the same generation with
   a conflicting checksum. Without such a floor a coherent older tip and
   an unpublished tail are indistinguishable from whole-store rollback.

Reservations precede signing. A verified completion must be durable before
release. Recovery must retain all reservations, completions and permanent
safety records independently of block or state retirement. Do not retry
against an earlier snapshot after an uncertain decision.

## Evidence required before adoption

Exercise explicit creation and incompatible reopen, simultaneous writers,
stale tips, short and interrupted writes, sync and rename failures, crash
points around each barrier, trailing extents, missing dependencies and
corruption of every committed region. Reopen after each case and compare
old readers and signing history. Run both optimization levels. Separately
report commit through final barrier, cold process reopen through verified
index reconstruction, already-pinned reads, allocated and retained cell
and owned value bytes, peak memory and actual file and process writes.
Compare against SQLite with the same transactions and durability scope.

## Experimental RXT1 header

The fixed 213 bytes contain the following fields in order. Header and payload
checksums use BLAKE2b-256. The profile digest and expected instance identity come
from the caller. The codec checks framing and integrity. Mutation validity
and filesystem ordering require the higher layers described above.

| Offset | Field | Bytes |
| ---: | --- | ---: |
| 0 | ASCII RXT1 | 4 |
| 4 | Instance | 32 |
| 36 | Genesis | 32 |
| 68 | Profile digest | 32 |
| 100 | Full (0) or light (1) | 1 |
| 101 | Generation | 8 |
| 109 | Exclusive log end | 8 |
| 117 | Previous header checksum | 32 |
| 149 | Payload digest | 32 |
| 181 | Header checksum over bytes 0 through 180 | 32 |

Each nonempty payload concatenates one or more operations. A one-byte
tag selects immutable insert (0) or upsert (1). The key and value each
consist of a u64 length followed by exactly that many bytes. Empty fields
are valid. Replay uses a caller-bounded list in append order, with newest
matching key winning. This simple reference index has linear lookup and
potentially quadratic recovery cost. Keep all indexed bytes immutable.

## Session adapter

The experimental `@journal.session.open` requires a caller-held exclusive lock
and an admitted publisher callback. Pin the verified log, index, session
and disjoint staging arena until all transactions finish and the adapter
is discarded. The callback receives the exact previous header, candidate
header and staged mutation bytes. It must compare the expected tip under
lock and report success only after durable publication. A false result
fences this session regardless of how far publication progressed. No
callback may reenter the session. Successful mutations retain staging
space until reopen. Reopen with independently verified bytes and fresh
scratch to reclaim that space. The adapter alone provides no disk barrier.

## Local file ownership probe

Run `python3 -B verification/storage/files.py --level 3` and repeat at
level 0. The optional host probe uses private scratch below build,
explicit creation beneath an open parent descriptor, stable nonblocking
exclusive locks, and real synchronization of files and directories.
Darwin additionally requires F_FULLFSYNC. A host that refuses a barrier
cannot pass this probe. Check contention across tip replacement, missing
files, invalid lengths and symlinks before adding a publication path.
The private directory and its parent must be controlled by the owner.

## Locked publication probe

Run `python3 -B verification/storage/publication.py --level 3` and
repeat at level 0. Open the stable lock with `@files.acquire_existing`,
then use `@publication.open` on fresh storage. The exclusive lock stays
held until the session and adapter are discarded and the files closed.
Recovery checks the selected prefix and repeats log and directory barriers.
Each nonempty commit rechecks the selected header before appending, syncs
the complete log, then syncs and closes a staging tip before replacing
the tip and syncing its directory.

The host independently encodes every header and operation. It checks
a synthetic immutable intent and replaceable head across reopen, a staged
successor, a surplus tail, incompatible mode, stale and conflicting anchors,
truncation and corruption. The synthetic rows do not exercise live signing.
These tests use real barriers but do not simulate device power loss.

## Publication failure exercise

Run `python3 -B verification/storage/faults.py --level 3` and repeat at
level 0. Only the scratch verification module redirects three calls in
expanded IR to test shims. The harness requires an exact match for each
site. It exercises nine events per replacement transaction, including
the two initial reopen barriers. Inject an error and an immediate process
exit at each event. Also test interruption, short progress and stalled
writes on both log writes and the tip write. Reacquire the lock and check
the selected head and immutable intent against the prior trusted anchor.
A worker exit before directory sync leaves the replacement visible on
the running host. This does not predict which namespace survives power
loss. Device caches and media error behavior require separate testing.

## Matched payload comparison

Run `python3 -B verification/storage/matched.py build/vectors --level 3`
and repeat at level 0 with the pinned SQLite object and vectors used in
the checkpoint experiment. Two pairs run in alternating order by default,
one worker process per arm. Each worker creates a fresh store per family,
commits the exact signed block and full posterior as two immutable
ordinal-keyed values in one transaction per step, closes, reopens once
and reads both rows in a deterministic shuffle. Genesis identifies each
family and is excluded from the payloads. Validate all 1,000 pairs of
bytes against fixture digests and rebuild each posterior root outside
timing. Worker failure aborts the run.

This measures the common %Store contract. It excludes signed transition
execution, RXB1 admission and selection. Both adapters run in one native
bridge. SQLite uses its existing FULL and fullfsync settings. Native
publication requires explicit log, tip and directory barriers. These
are synchronous commit requests with different host implementations.
No hardware power-loss equivalence is established.

Report nanoseconds for creation, begin through commit, close, reopen and
each read transaction. Reopen includes native chain verification and
index reconstruction, while SQLite opens its schema and loads values on
demand. Native fetch copies from the resident log. No cache eviction is
attempted. Preallocation and input preparation are outside the timers.
Peak worker RSS includes allocated buffers, fixture preparation and
verification. File bytes sum logical member sizes after closing each
writer. Process write counters span store creation through writer close
per family and exclude prior fixture staging. These OS counters can be
affected by delayed writeback. They do not measure device wear.

## Matched RXB1 admission

Run `python3 -B verification/storage/admission.py build/vectors --level 3`
and repeat at level 0. Add `--full` for the two generated Full schedules
with signed siblings. Use the same offline signing and transition
dependencies as durable.py. The driver prepares accepted transitions once
through the signed replay before starting fresh alternating storage workers.
Keep these captures private. Their checksums detect accidental changes.

Each arm uses the original full-state RXB1 layout and the same storage
import, link, insertion index and catalog operations. Genesis is durable
and timed separately. Admission includes parsing the accepted header,
checking and encoding the state, and the complete storage transaction
through commit. It excludes STF execution and host preparation. Snapshot
timings include native record verification and retained ancestry lookup
on a single reopened handle per family. Compare every signed block, map,
recomputed root, transition fact and signed ancestor outside timing.
Native space is preallocated from the fixture sizes with headroom for
metadata and counts toward peak worker memory. The same synchronization
and cache caveats apply as in the paired payload experiment.

## Runtime boundary

The normal runtime is one native xllc Ragnaröx executable. Storage is
linked into that executable. Any MCP transport runs inside the executable.
The Python scripts, compiler, host bridges and crash workers referenced
here are independent verification tools. No setup or operation of a running
node depends on those tools. SQLite remains the linked default.

## Retention planning

`@history.plan` consumes one parent-before-child catalog snapshot with
externally resolved dependency holds and pin counts. Derive a seven-day
example using `@history.week` with the profile slot duration (100,800
six-second slots). Block and state windows are independent and archive
applies separately. A window of zero preserves newer slots, genesis,
finality and holds. Previously retired payloads require explicit backfill
when expanding coverage. A required hold on missing data fails closed.

All descendants of the finalized version stay active. Explicit unresolved
branches also preserve their replay routes through the nearest anchor or
finalized version. Aggregate external finality, obligation, audit and
dispute references before planning. Never feed metadata, signing journals
or custody bytes to this planner. A plan alone cannot authorize physical
reclamation. Publish retirement under the same generation and pin budget,
and keep old immutable extents until the last reader releases them.

## Split RXB1 extents

`@extent.split` first admits a complete RXB1 record under the selected
profile. The two payloads then borrow the exact signed wire (or trusted
genesis header), and the complete little-endian count and ordered map
entries. The independent RXE1 descriptor contains the first 76 RXB1
bytes, length-prefixed sealer and accumulation facts, block digest,
state digest, original RXB1 checksum and finally a checksum of all
preceding descriptor bytes including the four-byte RXE1 tag.

Look up the descriptor by signed hash and posterior root before using
either payload. A surviving payload can be verified without its peer.
When both survive, `@extent.join` restores the exact original for ordinary
RXB1 decoding. This codec does not change default persistence or retire
any live data. The descriptor and ancestry index must remain available
independently of payload retirement.

## Exact version metadata

`@version.open` constructs a sorted signed-hash permutation over
caller-pinned authenticated metadata. The caller must first bind the store
identity and every signed parent to its insertion index. Check genesis,
prior roots, increasing slots, duplicate hashes and hard-finalized ancestry
before exposing a generation. Rebuilds need fresh scratch. Construction
uses insertion sort and queries use binary search. The experimental
index does not replace the chain query API.

`@version.resolve` requires the full signed hash and posterior root
and distinguishes unknown hash, root mismatch, explicitly retired
payload and advertised availability. A retired state can coexist with
an available block and conversely. An advertised payload still needs
a checked read. A missing live extent is an error. Releasing the handle
expires all borrowed metadata, independent of other generations.

## Bounded read-only replay

`@bounded.open` reconstructs one verified generation under the same
admission lock using a caller-bounded operation index, copied key bytes
and one transaction scratch buffer. It rechecks every header, operation
and payload before admitting the pin. The scratch buffer expires on
return. The descriptor, keys and index remain live through close.
A reader uses its own file position and rechecks the digest of each
requested value after copying it from disk. Read damage fences the pin.

Run `python3 -B verification/storage/bounded.py --level 3` and repeat
at level 0. Check independent old and new pins, short scratch, corruption
after admission and rejection after close. The descriptor remains safe
when the writer appends and removes only unpublished tails. Physical
compaction or in-place reclamation requires independent pin coordination.
This experiment still uses a full resident writer and linear reverse
key search. Index cost grows with retained operations.

## Matched reader comparison

Run `python3 -B verification/storage/reopen.py build/vectors --level 3`
and repeat at level 0. Use the same signed replay prerequisites as
admission.py. Write one native RXB1 log per Tiny family, then alternate
two reader pairs in fresh processes. All readers verify the same log,
read the same shuffled versions including genesis, and immediately
repeat the order. The first-pass total plus open covers verified replay
and one complete snapshot sweep. Steady timings cover only the second
sweep. No cache invalidation or simulated cold boot.

Report peak per-family retained buffers separately from the transient
transaction scratch, which is overwritten and dropped after bounded
admission. Allocated bytes include full reserved capacities. Retained
bytes use the initialized operation count and actual key lengths or full
log size. Both include native handles. Worker RSS additionally includes
host objects, fixture checks, compiler bridge loading and snapshot
scratch. Input preparation, allocation and independent result checks
are outside native timers. Both modes use the same full-map writer.

## Light singleton witnesses

The trusted chain layer supplies an authenticated signed header and
independently accepted posterior commitment. `@witness.header` requires
a light identity, complete header framing and matching signed hash.
The header's own state field describes the parent. Never treat a peer
response as an authority for the posterior. `@witness.point` applies
the existing CE 129 verifier to an inclusive singleton interval. It
distinguishes a present empty value from an authenticated gap. Invalid
or incomplete evidence fails verification. Only missing local coverage
can be reported as unknown. Values borrow the verified response body.

## Light cache persistence

`@light.open` requires a light instance and a trusted generation floor.
The same native recovery code rejects a full-mode tip. Keep the handle
at a stable address with its own buffers and exclusive files. A checked
point put binds the signed header to its accepted posterior and stores
the exact witness under hash, root and key in one transaction. Duplicate
header bindings must agree. On lookup, check the header and proof again
using disjoint scratch. Missing or evicted evidence returns unknown.
Eviction appends a marker and does not erase the header, affect another
key or reclaim old bytes. Run `python3 -B verification/storage/light.py
--level 3` and repeat at level 0 to check real reopen and mode isolation.

## Offline SQLite copy

Keep the SQLite owner stopped and retain a backup. Supply an existing
SQLite adapter and a fresh locked full-mode destination with an independent
instance ID. The profile field here is SHA-256 over the 48 little-endian
parameter bytes following RXM1. The source catalog must match the supplied
configuration and genesis. Hold one SQLite read transaction through both
scans. Copy every key and value in BLOB order in one synchronous native
commit, including unknown namespaces and signing evidence. Reserve one
operation per row, 213 header bytes and 17 framing bytes per key/value
pair in addition to the data. This prototype needs the entire copy in RAM.

Reopen from the log under the same lock with the committed tip as the
minimum generation. Compare the recovered operations byte for byte with
the second scan. Quarantine a failed destination even if its tip advanced.
A successful copy proves byte equality within the snapshot. It cannot
establish source validity or signing authority. Keep SQLite authoritative.
Before any separately reviewed cutover, audit recovered ancestry, roots,
heads and safety records against independent trusted evidence. Never run
two signers or revert to an older signing history.

Run the offline admission probe's prepare function to retain an input
directory containing records.json, then run
`python3 -B verification/storage/migration.py DIRECTORY --level 3`.
Repeat with level 0 and use `--full` for the generated Full cases. The
probe retries with short buffers, rejects a second copy, checks the
SQLite file digest and recovers every signed snapshot by path.

## Derived fork indexes

After checking a catalog, transfer its version pin into `@fork.open`.
Supply separate slot, parent and scratch arrays. Only scratch can be
reused immediately. Stable radix passes preserve admission order among
ties. Use `@fork.find` with a slot or the parent's position from the same
generation. Genesis has no incoming edge. A childless parent yields an
empty range and an invalid parent fails. The borrowed positions include
retired versions so the caller still checks block and state availability
individually. Release `versions` with `@version.release` to invalidate
the entire view. Rebuild both permutations on recovery.

## Split publication

Use a dedicated full-mode instance for `@segment.open`. Reserve 34-byte
physical keys starting with 00 00 for signed bytes and 00 01 for state,
followed by the signed hash. Keep the RXE1 descriptor at B plus hash.
Use the adapter consistently for all ordinary logical operations. Keep
the underlying handle private to recovery and retention. The adapter
refuses logical access to both physical namespaces and rejects record
replacement. All three inserts, ancestry, acceptance order, time and
catalog changes commit under one tip. A failed insert poisons the write.

Reserve independent descriptor, wire and state scratch, decoder entries
and ordering space for the largest complete record. An ordinary snapshot
requires both payloads and reproduces the original RXB1 checksum before
the existing decoder rechecks the commitment. Single-payload consumers
check the exact trusted hash and root with `@extent.parts` and use
`@segment.payload` for the requested digest.

Run `python3 -B verification/storage/segments.py DIRECTORY --level 3`
on the same capture inputs as the offline migration check. Repeat at
level 0 and add `--full` for Full. The probe repeats each import and
recovers every snapshot in reverse order after reopening the files.

## Guarded copy-out

Freeze the authenticated version index, hard-finality choice, unresolved
forks, live pins and all external obligations under exclusive ownership.
Call `@compact.copy` on two distinct split publication sessions. Use a
fresh destination instance in the same profile at generation zero.
The source generation, genesis, selected heads, parent links, slots,
posteriors, descriptors and both physical payloads must agree with the
pin. The planner refuses missing mandatory coverage. Every non-payload
operation is retained in order, even a shadowed journal value. Transaction
boundaries change. A present empty physical value explicitly retires one
payload. A missing physical key is an error.

One synchronous transaction publishes the candidate. Keep the source
and its external trusted tip. Verify a fresh reopen and audit coverage
and safety records before considering a separately reviewed switch.
Drain readers before removing any old files. This offline experiment
needs both logs on disk and staging space for the retained copy. It
does not delete source files, transfer signing authority or automatically
select a candidate. The owner must supply complete, verified obligations
from the same frozen revision.

Run `python3 -B verification/storage/compact.py DIRECTORY --level 3`
on the generated Full inputs and repeat with level 0. The independent
bounded reader keeps the old file descriptor through publication and
candidate recovery. The probe checks all retained operations, the two
retired payload markers, audit history, stale generation and reuse.

The copy-out probe also activates an experimental voting round, completes
one prevote reservation and leaves the next precommit pending. After
reopen it verifies the active selector and exact completed response.
Retrying the pending intent must still return pending and changing its
digest must fail without advancing the native tip. As in the structural
vote tests, the response is an opaque 64-byte fixture. No signer runs.

## Admission CPU

The signed admission worker reports process CPU nanoseconds for genesis,
signed import, genesis snapshot and ordinary snapshot separately. The
process clock brackets the two wall clock reads and the native bridge
call. It includes user and system time charged to the calling process.
It excludes host preparation, result verification, fixture generation
and time blocked waiting for durability. Report wall latency separately.

## Range proof comparison

Run `python3 -B verification/storage/ranges.py DIRECTORY --level 3`
on the Tiny and Full signed capture directories and repeat with level 0.
The probe samples the anchor, middle and last versions per family. It
requests inclusive windows of 1, 8 and 32 entries at the start, middle
and tail, clipping to the available map. Each request allows the entire
interval. The native CE 129 producer uses the pinned flat map. Its
consumer verifies the reply against the same target. Independently
check every encoded key and value and compare the proof to both grouped
boundary paths with their common prefix emitted once. The path oracle
also checks each complete node against the reference heap.

The two timers cover different work. One measures grouped endpoint
paths including the repeated start and end for a singleton. The other
measures the flat producer plus verifier, including value encoding and
commitment checks. Neither includes opening the view or network I/O.

## Node startup archive check

After building the [native Tiny node](../node/README.md) and its public
test inputs, run `python3 -B verification/storage/nodecopy.py
build/ragnarox build/public-tiny --level 3` and repeat at level 0.
The executable initializes a fresh SQLite archive under an empty PATH.
The offline probe holds the node directory lock, reopens the existing
archive, checks its public binding and runs the same node recovery code
on the reopened native candidate. A different position with the same
genesis must fail on both sides. The node continues to use SQLite.

Run `python3 -B verification/storage/copyfaults.py --probe
build/ragnarox build/public-tiny 3` and repeat at level 0. The offline
probe reuses the publication shims during migration. It interrupts the
two initial synchronization calls, seven publication operations and
two readback barriers. Each site exercises a returned error and worker
exit. Recovery requires generation zero with no rows before rename or
the complete node archive after rename. The parent compares the original
SQLite file after every attempt. These process failures do not simulate
loss of power or filesystem cache contents.

For stopped public Tiny fixtures with retained blocks, run
`python3 -B verification/storage/archivecopy.py PANEL/5 PANEL/stopped --level 3`
and repeat at level 0. Supply only cleanly stopped archives. The restart
verifier takes the directory lock and reads the SQLite image and rows
together. Migration runs on a private duplicate. The check compares that
duplicate with the input after the retries, then opens a new native
session and compares every key and value, both heads, the history and
each retained snapshot against the independently decoded source.
This includes pending and completed signing records, evidence and custody
deadlines when present. Byte equality does not establish signing authority
or re-execute the transitions.

## Isolated resident owner for #740

[The fixture owner](resident.xlls) wraps the current resident journal.
It is for isolated full-mode tests only. It has no signer, startup path,
external authority or automatic repair. It accepts a dedicated private
directory, an independently supplied store identity and one exact RXT1.
An earlier authenticated tip is insufficient even when replay could
accept the current tip as its descendant. No file in this fixture
establishes freshness.

Use one serialized caller, stable private names and cooperating writers.
Open a fresh description of the supplied directory and take its exclusive
nonblocking lock before inspecting the namespace. Only explicit creation
with the correct initial tip can populate an empty directory. Hold this
outer lock across the internal creation and reacquisition of the permanent
gate. Require only `db` in the root. Its only members are `lock`, `log`
and `tip`. Only `lock` must stay empty.
Verify types and single links, match the held directory, gate and log to
their names and check exact EOF, tip and absence of pending evidence.
Recheck before physical publication and after the final barrier. This is
not protection against hostile namespace races, undetectable replacement
while closed or overwrites of pinned data by an uncooperative writer.

Supply a zeroed stationary owner, fresh zeroed lease and disjoint log,
row and staging allocations. Retain all scratch until terminal cleanup.
Every Store copy points to the original lease. Keep that lease allocated
and stationary until the last such copy is gone. Never reset a used lease.
Closing during a transaction or publisher callback refuses without
consuming ownership. A failed publication fences further transactions
but permits cleanup. Terminal close fences the lease first, consumes the
gate and outer descriptor once and reports close failures. Discard a
failed-close owner. A successfully released owner may open again with
a different lease. No supported operation dereferences a retired lease's
old scratch. Access through a dangling pointer remains invalid.

### Capacity accounting

Each physical mutation needs one index row and 17 bytes plus the full key
and value in append staging. Committed staging remains pinned for the
session. Replacements, including identical-length ones, consume new space.
Each nonempty transaction adds another 213 bytes to the committed log.
The initial replay allocation must accommodate the **resulting** log end
after every acknowledged write. The session checks row and staging limits
before publication. The checked successor computation refuses generation
wrap or offsets above signed 64-bit range. The owner then checks that
successor against the replay allocation before calling the file publisher.

The [offline driver](../verification/storage/resident.py) exercises a
synthetic envelope using the current Tiny buffer widths. The opaque
values test capacity, not protocol validity. Each payload column gives
bytes per transaction, including all mutation framing.

| Transaction | Count | Mutations each | Key/value lengths in bytes | Payload |
|---|---:|---:|---|---:|
| Genesis | 1 | 5 | T 1/40, B 33/65536, H 33/512, I 9/73, M 1/205 | 66,528 |
| RXN1 and RXD1 bindings | 2 | 1 | 4/32 | 53 |
| Child import | 64 | 4 | B 33/65536, H 33/2262, I 9/73, M 1/205 | 68,220 |
| Progress | 1 | 4 | F 1/117, RXGJ 12/4096, RXGF 4/76, M 1/205 | 4,580 |
| Ranked ballot | 24 | 3 | rank 20/2318, manifest 17/93, M 1/205 | 2,705 |
| Proposal reservation | 1 | 1 | 37/177 | 231 |
| Proposal completion | 1 | 1 | 37/131072 | 131,126 |
| Vote reservation | 1 | 2 | vote 50/182, watermark 33/91 | 390 |
| Vote completion | 1 | 2 | vote 50/246, watermark 33/91 | 454 |

The widths follow [genesis](../node/archive.xlls), the [driver](../node/driver.xlls),
[history slots](../node/owned.xlls), [record space](../node/records.xlls),
[Tiny headers and ballots](../node/capacity.xlls), [voter buffers](../node/voter.xlls)
and [author scratch](../node/produce.xlls). A six-voter manifest uses
49 prefix bytes, twelve counts and a 32-byte checksum. Two phases with
two statements per voter permit 24 ranked rows. These independent upper
bounds need not all be achievable simultaneously by a valid chain.

The panel needs 345 physical rows, 4,634,415 staging bytes and 4,654,863
replay bytes across 96 transactions. These are three separate allocations.
A longer service lifetime, further rounds, repeated head updates, custody,
audit, received messages and other operations require additional space
under the same formula. No finite bound on all future replacements follows
from the block count. Budget each additional transaction and reserve space
for completion before any future signing integration. On exhaustion, stop
admitting work, check cleanup and provision larger buffers for verified
reopen. Never clear a pending operation, evict safety history or start
an empty store to recover space.

Run `python3 -B verification/storage/resident.py` with the project toolchain.
It uses only disposable directories and an optimized native image.
It checks each one-short limit against the last two-row transaction,
exact and undersized replays, growth, lock contention, stale handles,
publisher reentry, checked close and preservation of unexpected evidence.

### Repeated keys and future file selection

The 345 mutations above leave 230 distinct keys. The catalog alone
accounts for 90 writes to one key. A separate control repeatedly stores
the same eight bytes under a one-byte key in individual transactions.
After N writes the map still has one entry, but it takes N rows, 26N
bytes of uninterrupted staging and 239N bytes of log. At 64 writes this
is 1,664 staging and 15,296 replay bytes. The next write fails at the
configured limits. Reopen refuses the first tip despite identical logical
contents. At 1,024 writes the same formula gives 26,624 staging and
244,736 replay bytes.

A future storage rotation must distinguish the logical snapshot from
the selected physical files. [The split copy](compact.xlls) retains
every shadowed non-payload operation, so copying alone does not bound
this growth. Evaluate a verified snapshot and fresh journal with an
explicit policy for retained obligations, safety history and replacements.
Reuse the [handoff controls](../verification/storage/handoff.xlls) where
applicable. Under a stable lock outside both candidates, validate and
durably select the new file epoch against the exact old and new StoreID
and RXT1 pairs. Reject stale owners even at the same state root. Keep
the old files until readers drain and retire them in a separate step.
Root equality cannot convey signing authority. No rotation, retention
limit or new file format is implemented here.

### Isolated standalone purpose profile

For new standalone node stores only, [purpose.profile](purpose.xlls)
derives a 32-byte SHA-256 digest from these 105 bytes in order.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 24 | ASCII `ragnarox/node/profile/v1` without a terminator |
| 24 | 1 | 1 for unsigned operation or 2 for signed operation |
| 25 | 48 | Canonical little-endian catalog fields from trusted configuration, excluding `RXM1` |
| 73 | 32 | Independent node-supplied BLAKE2b-256 binding of the complete RXN1 configuration |

Use the same profile from generation zero. `purpose.matches` takes
the 97 serialized StoreID bytes at RXT1 offsets 4 through 100. It checks
only the profile and raw full mode byte zero, before Boolean conversion.
There is no fallback to the generic migration digest. Existing stores
and controlled startup fixtures retain their original identities.

The caller still needs separate instance and genesis checks, exact replay,
logical configuration and history checks, and any required external
authority. This digest alone establishes neither freshness nor permission
to sign. No startup or writer uses the helper here. Run
`python3 -B verification/storage/purpose.py` for independent byte and
chain checks with synthetic bindings.

### Ordinary Tiny genesis inspection

[plain.open](plain.xlls) is an isolated existing-only reader for the
ordinary unsigned two-transaction archive. The caller locks the outer
data directory, validates the configuration and supplies a dedicated
native directory descriptor. Keep the outer lock until checked shutdown.
The reader holds its own native directory lock and the stable database
gate. It opens members read-only, repeats the log and directory barriers
and refuses unsupported barriers. Failure leaves the archive untouched.
There is no writer transition or publisher.

Use the canonical RXB1 length R and bare header length H from the trusted
configuration. The 65,536-byte input includes five RXN1 bytes. The
512-byte link includes 96 bytes of root, record digest and checksum.
Check 0 < H ≤ 416 and H ≤ R ≤ 65,531 before allocation with
`plain.bounds`. The two transactions use these exact widths.

| Operation | Encoded bytes |
| --- | ---: |
| T | 58 |
| B | R + 50 |
| H | H + 146 |
| I at zero | 99 |
| M (sole upsert) | 223 |
| RXN1 in a separate transaction | 53 |

Exclusive initialization needs six rows, R + H + 629 staging bytes
and R + H + 1,055 replay bytes including two headers. Preflight all
three before creating files. Existing-only inspection uses the same
six rows and replay budget with zero staging. The maximum replay
allocation is 67,002 bytes. A suffix, additional operation or changed
boundary fails admission. No larger allocation can extend this format.

Supply the expected genesis, RXN1 binding, canonical record and header
for the duration of open. The local instance is a consistency label.
A coherent older or cloned matching store is indistinguishable. This
path provides neither freshness nor signing authority. Keep the
controller-pinned fixture separate. The node still verifies logical
history and configuration before serving requests. Pin disjoint replay
and row buffers through checked close and keep the single-use lease
alive until all copies of the read interface have been discarded.

Run `python3 -B verification/storage/plain.py` for the offline controls.
The default fixture fills the maximum physical widths with synthetic
bytes. It does not assert node validity. With the public fixture
binaries already built, add `--public` to repeat the checks with the
canonical public anchor.

### Pinned full-history inspection

`resident.inspect` requires the caller's independent full StoreID and
exact tip on every open. Use zero staging and pin disjoint replay and
row buffers until checked `resident.close`. Keep the single-use lease
alive until all copies of the read interface have been discarded. The
owner holds both native locks, verifies the complete journal from
generation zero and checks the exact physical extent and namespace
before and after synchronization. No writer or publisher is installed
for inspection. A direct write poisons the active read transaction.

The caller supplies trust and validates logical history before using
any result. The ordinary Tiny path separately enforces unsigned purpose,
configuration and exact initialization layout. Neither reader promotes
to a writer. See the [full-history checks](../verification/node/native_history.md)
for the scope of branch recovery.
