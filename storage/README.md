<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local storage

See the [versioned storage proposal and Tiny payload baseline](DESIGN.md)
and the [checkpoint recovery measurements](INCREMENTAL.md) for experiments
alongside SQLite.

[Record encoding](record.xlls) is a local format. It takes the original
accepted block and the full posterior state resulting from the signed
transition. Only a trusted genesis may supply a bare signed header with
no sealer or accumulated reports. The caller must validate the seal,
extrinsic, ancestry and transition before storage. A checksum detects
accidental damage. It cannot authenticate an untrusted database.

`%StoredBlock.target` is the [chain target](../chain/history.xlls).
The signed header includes its seal. Its state field is the **parent's**
root. The target root is the **posterior** root computed from this
record's complete map. That map becomes the prior for a child. A
`%Snapshot` supplies the selected block and signed headers in descending
ancestry order beginning with that block.

## RXB1

Fields occur in the following order. Fixed integers are little-endian.
Variable byte strings use the [natural length encoding](../codecs/natural.xlls).

| Field | Encoding |
| --- | --- |
| Magic | Four ASCII bytes `RXB1` |
| Profile | Core count and epoch length, each u32 |
| Identity | 32-byte signed header hash, 32-byte posterior trie root |
| Block | Variable original wire bytes including extrinsic, or genesis header |
| Sealer | Variable verified fallback key or winning ticket, empty for genesis |
| Accumulation | Variable concatenated 32-byte hashes of reports actually accumulated |
| State | u64 count followed by 31-byte key and variable value for each entry |
| Checksum | BLAKE2b-256 of every preceding byte |

`@record.encode` accepts unordered state. It validates the lexicographic
permutation produced by MSB-first trie partitioning before using it.
`@record.decode` requires strict key order, recomputes the signed header
hash and trie root and rejects trailing data. Both take one trie entry
and one scratch index per state row in `%MapSpace`. Decoding also needs
one state slot per row. Use disjoint input, output and scratch. Discard
output on failure. Decoded slices borrow the input and state slots.

Run `tools/native-xllc test tests/storage/record.xlls -O0` and repeat
at `-O3` for Tiny and Full structural round trips and damaged records.

## Optional SQLite build

Use `make storage-sqlite` to initialize just the SQLite dependency and
produce `build/storage/sqlite3.o`. The storage adapter links this host
object explicitly. Protocol tests and normal setup do not need SQLite.

The gitlink pins the [official Git mirror](https://github.com/sqlite/sqlite)
at `65ceee7c97b1ec3db2c2e76a78f3c254abc1d473`, release
`version-3.55.0`. The build verifies the Fossil source ID and SHA3-256
of the generated C amalgamation against the
[upstream release entry](https://sqlite.org/releaselog/3_55_0.html).
When updating the pin, update both identifiers in
[the setup helper](../tools/storage_sqlite.py) from the corresponding
release. Check the source checkout and repeat generation in clean build
directories before reviewing the change.

The submodule defaults to `update = none` and shallow initialization.
For a missing or empty directory the helper invokes
`git submodule update --init --checkout --depth 1 -- vendor/sqlite`.
It refuses other revisions, branches, modified sources and untracked
files. Preserve local changes before preparing a clean detached checkout.
Keep the initialized checkout at the pinned revision across invocations.

Requirements include Python 3, Git, a POSIX shell, make, a host C
compiler named `cc` and network access for the initial fetch. Build
products stay under `build/storage/`. The upstream configure script
runs out of tree with `--disable-tcl --disable-shared`. It can build the
included Jim Tcl interpreter for source generation. The helper builds
`sqlite3.c` and `sqlite3.h`, verifies the release and compiles with
`-O3 -fPIC -DSQLITE_OMIT_LOAD_EXTENSION` and the
[shared native flags](../verification/native_target.py). The object
targets x86-64-v3 on x86-64 and Armv8.2-A with SHA3 on Linux ARM64,
both with generic tuning. Darwin ARM64 uses compiler defaults. Host
generators use the upstream build defaults. Dynamic extension loading is
disabled. Keep the upstream defaults for threading and durability.

## Transactions

[Backend](backend.xlls) is the native storage boundary. `%Store` owns
one opaque context and begin, read, write and finish callbacks. A
caller must exclusively lease the handle until it finishes a transaction.
Use separate handles for concurrent work. Always call
`@store.finish(store, success)` after a successful begin. Supply false
on **any** failed operation. A false finish result denotes an aborted
or uncertain transaction. Reopen and check the durable result before
taking any dependent action. Do not retry a signing request on that basis.

`@store.read` copies into a disjoint caller buffer. A present result
with `found` clear means absent. A present empty value is distinct.
An absent result is an error, including short storage. Use
`@store.write` with `replace` clear for insert-only keys. The backend
borrows keys and values only during the call. Keep all transaction
buffers live for their respective calls.

[SQLite](sqlite.xlls) takes an absolute local path with one final NUL byte.
Use a private local database per chain on a filesystem supporting
SQLite locking and sync. Close the handle once with `@sqlite.close` and
discard its copies. The adapter opens in private-cache, full-mutex mode,
requires the pinned runtime and refuses symlink traversal. It uses
SQLite's default rollback journal on a fresh database, full synchronous
writes and fullfsync where supported. Read transactions use query-only
mode. Write transactions use `BEGIN IMMEDIATE`. Lock contention normally
fails immediately. An ordinary `SQLITE_BUSY` on `COMMIT` can mean a
reader still holds the rollback journal's shared lock. Only while the same
connection remains in that transaction, the adapter retries just
`COMMIT` up to 32 times with a one millisecond sleep between attempts.
It checks a 32 ms monotonic budget before and after each sleep. Scheduling
and the final disk synchronization can take longer. Extended errors,
automatic rollback and exhausted retries follow the usual failure path.
There is no global busy timeout or replay of caller writes.

Within a caller-owned transaction, `@store.seek(store, lower, upper, dst)`
copies the first key in unsigned byte order at or above `lower` and strictly
below `upper`. An empty upper bound means no limit. The result uses the
same absence and error conventions as `@store.read`. A hit borrows `dst`,
which must be disjoint from both bounds. Treat the key as a lookup hint
and verify the corresponding records before using them. Check transaction
finish even on exhaustion. An unsupported adapter has a null seek callback
and returns failure. A wrapper changing the context must install its own
callback or clear it.

SQLite uses its primary key and leaves no cursor open between calls.
The resident journal scans the visible mutation prefix once per seek,
including staged writes and replacements. Replacements retain membership.
A pass over many manifests can therefore cost one full scan per manifest.
No key shape is filtered. A short destination for the true minimum fails
even if another key would fit. A malformed short successor is returned
verbatim for rejection by the caller.

The adapter owns the entire database. It accepts exactly one schema
object, `CREATE TABLE rx(k BLOB PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID, STRICT`.
Open acquires a writer lock for creation and exact schema validation.
Incompatible tables, other objects and triggers cause rollback. The
adapter never migrates an existing database or adopts another schema.
Keep other clients from changing the schema after open. Strict columns
require binary keys and values. Insert-only writes explicitly ignore
key conflicts and require one inserted row for success. An explicit
rollback discards the entire transaction.

Run `python3 -B verification/storage/native_transactions.py` after
`make setup` to check the native journal without SQLite. The standalone
checks cover ordered reads, capacity limits, rollback, cold reopen and
lost commit acknowledgments.

Run `python3 -B verification/storage/native_history.py` to check fork
recovery, proposal and vote reservations, and signed ballots on a private
native store. The host checks independently encoded journal prefixes at
each cold reopen. Four processes contend for ownership. One acquires
the reservation and exits without closing. The other three and a fresh
process must each observe the pending reservation. The ballot fixtures
use Node.js with the public test identities in
`verification/validator/edkeys.py`.

After `make setup`, run `python3 -B verification/storage/transactions.py`
for all four native suites. Each uses its own temporary stores at `-O3`.
The launcher covers transactions, history and signed ballots, progress
and custody without building SQLite.

While the SQLite adapter remains supported, run `make storage-sqlite`
and `python3 -B verification/storage/commit.py` separately to check
commit retries, timeout, rollback denial and automatic rollback.
These controls retire with the adapter.

The independent [Verify storage](../.github/workflows/verify-storage.yml)
workflow runs the native checks on Linux x86-64 and ARM64 after each push to
master.

## Accepted transition facts

Call `@storage.facts(cfg, value, space, dst, report)` from
[transition](transition.xlls) immediately after a successful
`@transition.apply`, before reusing its inputs or workspace.
Supply disjoint output bytes for the 32-byte fallback key or 33-byte
ticket and 32 bytes per executed report. Reserve a separate scratch
buffer for the largest canonical work report. Keep both buffers
separate from the transition and its backing data.

The [copy helper](facts.xlls) takes the slot's entry in the posterior
Safrole schedule, including across epochs. It hashes only the executed
prefix of the accumulation plan in execution order. Each digest covers
the full canonical report. A package hash or a report still waiting in
the queue cannot substitute for an executed report. The output views
borrow only `dst` and remain valid across subsequent scratch reuse.
Use these views for `%StoredBlock.sealer` and `%StoredBlock.accumulated`.

The storage read result is named `%StoreFetch` so clients can import the
PVM and storage together. Existing callers that spell the old storage
type `%Fetch` explicitly must update that name. Its layout is unchanged.

## Accepted blocks and historical reads

Use [blocks](blocks.xlls) after validating the block under the selected
chain rules. The first call supplies the trusted genesis header with
its complete posterior map and no extrinsic or sealer. Use a separate
private database per chain and verify the configured genesis on recovery.
A local checksum detects accidental damage. It cannot authenticate a
database supplied by an untrusted party.

`@storage.import` takes the accepted block and a disjoint `%StoreSpace`
with trie workspace, space for its entire RXB1 encoding and a link
buffer large enough for either the parent or child signed header plus
96 bytes. The parent must already exist, have a smaller slot and have
the posterior root named by the child. Importing an identical record
again succeeds without changing the catalog. A changed record under the
same signed hash fails. To check duplicates, compare the candidate's
RXB1 digest with both the link and the independently rehashed block row.

All rows below commit together. Integers use little endian. Digests
use BLAKE2b-256. Namespaces are single ASCII bytes.

| Key | Value |
| --- | --- |
| B + signed header hash | RXB1 complete record |
| H + signed header hash | Posterior root, RXB1 digest, signed header, digest of preceding fields |
| I + zero-based u64 index | Index key, signed header hash in acceptance order, digest of both |
| M | RXM1 catalog |
| T | Clock high-water mark in u64 JAM seconds and its digest, initialized at genesis |

The 205-byte catalog starts with the four magic bytes and the eight
`%Config` fields in declaration order and width. Three u64 fields store
the block count, revision and signed evidence count. The 32-byte genesis,
best and finalized hashes follow, then the one-byte eligibility flag and
a digest over all preceding bytes.

Genesis sets the block count and revision to one, starts with zero
evidence records and sets both heads to genesis. A new block advances
the block count and revision and clears eligibility until chain
selection runs. A crash in this interval preserves the finalized
identity and leaves authoring disabled. No fork data is deleted.

[Snapshot](snapshot.xlls) reads one exact signed hash and posterior root
under a single read transaction. Supply disjoint `%SnapshotSpace` buffers
for the RXB1 bytes, decoded state slots, trie workspace, packed link
rows and header views. Allow one link even at depth zero. For positive
depth, reserve one link per returned header. The ancestry starts at
the selected block and stops at genesis or the requested depth. The
selected posterior map is the next transition's prior. All views remain
valid after close until their caller buffers are reused.

## Selection and recovery

[Heads](heads.xlls) reads the best and finalized targets together.
Supply a `%HeadsSpace` with two disjoint link buffers, each sized for
the largest retained header plus 96 bytes. Returned headers, roots and
hashes borrow that workspace. Keep it separate from selection scratch.

Use [recovery](recovery.xlls) to enumerate all retained identities.
Begin at index zero with the revision from `@storage.heads`. Verify
genesis against the configured anchor. Read exactly the first result's
`count` entries at the same revision. Each target borrows the supplied
`%HistorySpace`, which needs a single link buffer. Read each block with
`@storage.snapshot` and preserve its required fields before reusing the
buffers. Rebuild accepted history in insertion order, including siblings
outside the selected chain. A failed lookup is an error. On a concurrent
change, restart recovery from fresh heads.

Run chain selection and verify any finality evidence independently.
Pass the original heads and a copy with the proposed targets and
eligibility to `@storage.select`. Keep the original revision in both
arguments and use separate scratch. The transaction compares both
complete original identities, eligibility and revision. It checks
that finality only advances and the best descends from the new
finalized block. A successful selection advances the revision even
if the targets are unchanged. Re-read before any later decision.

On a conflict or no eligible candidate, set eligibility false and
supply the existing finalized target for both fields. The best field
is then only a placeholder. Never authorize a proposal while eligibility
is false, including after a crash between import and selection.
Immediately after a new import the old best may still be visible with
eligibility false. Its identity carries no authority until selection.

## Proposal signing

Use one database per chain and route **every** use of a given signing
key through that database. Never restore an older backup and resume
signing. A rollback of durable state would lose the refusal history.
No secret key material enters storage.

After checking eligibility and preparing the unsigned header, pass
the exact heads, the 32-byte public signing key, slot and BLAKE2b-256
of the canonical unsigned header to [proposal](proposal.xlls). Keep
all inputs disjoint from scratch. Supply a separate heads workspace
and a row buffer of 177 bytes plus the largest signed block. Returned
signed bytes borrow the row buffer.

Only a fresh `Acquired` permits one external signing operation.
`Pending` means the previous call may already have signed. Never retry
it. `Refused` covers an incompatible intent or stale decision. A storage
failure (none) grants no permission, even on an uncertain commit.
`@storage.proposal.read` can also return `Absent`. Readback is historical
and grants no authority to sign or publish.

Verify the resulting signature, canonical block and transition before
calling `@storage.proposal.complete` with the original inputs and full
signed block. Completion checks current heads, parent, prior root, slot
and unsigned digest, and accepts only a byte-identical repeat. A fresh
`@storage.proposal` can replay a `Complete` response. Recheck release
conditions and verify the stored response before publication.

The key is ASCII P, public key and little-endian u32 slot. The RXR1
row repeats the key followed by the little-endian u64 revision, parent
hash, posterior parent root, unsigned digest, optional signed bytes
and BLAKE2b-256 checksum. A changed validator index, fork or revision
cannot reopen a used key and slot.

## Audit inputs and disputes

After admission, pass the accepted block hash, kind, exact evidence
bytes and trusted receipt time in JAM seconds to `@storage.observe`.
The caller authenticates evidence, supplies its complete versioned
encoding (including proofs, signer and context) and serializes decisions
against this log. Use announcements, judgments, readiness changes,
disputes and bans for the corresponding `%EvidenceKind` values 0 to 4.
Include a sequence or decision identity for distinct readiness changes.
Do not infer readiness from missing observations.

The transaction checks the referenced header. A new observation also
checks and advances the shared clock, retains finality and disables
best selection until the caller recomputes it. Exact redelivery
preserves the first receipt and revision. Its retry timestamp neither
checks nor advances the high-water mark and grants no serving rights.
Conflicting judgments and the same statement on separate forks survive.
At the heads revision, read `@storage.observed` and use
`@storage.evidence` from zero to that count exclusive. Reauthenticate
the evidence against the recovered forks in insertion order. Any
failure requires recovery before selection or signing.

The observation key is E followed by the little-endian u64 ordinal.
Its value repeats the key followed by little-endian u64 receipt time,
32-byte block hash, kind byte, nonempty evidence bytes and checksum.
The lookup key is J followed by BLAKE2b-256 over block hash, kind and
evidence. The lookup value repeats that key followed by the ordinal
and checksum. Both checksums use BLAKE2b-256. Supply disjoint link
and observation buffers (header plus 96, evidence plus 82 bytes).
Read results borrow the observation buffer.

## Judgment and assurance reservations

Use [statements](statements.xlls) with the exact request from
`@judgment.request` or `@assurance.request`. For assurance use the
same parent hash. The caller authenticates the original header,
assignment, electorate and local decision. Serialize the operation
against changes to custody and the clock. Different forks may need
auditing even while there is no eligible best.

1. Supply the revision under which admission was checked, a disjoint
   197-byte `%StatementSpace` and an empty signature for `Acquire`.
   Use the same acquisition and uncertain-commit rules as proposals.
2. Keep the request live through the external operation. Check the
   signature and current decision through `@judgment.accept` or
   `@assurance.accept` before recording `Complete`. Storage also checks
   Ed25519 independently on completion and replay. Publish only after
   durable success and a final check that admission still holds.
3. Historical `Read` takes an empty signature. Replay may borrow the
   row until its next use. Completion borrows the supplied signature.
   After a revision change, repeat admission before using the new
   revision. An unchanged message can recover a completed response.
   Pending still forbids a second external request.

RXR1 uses V, the 32-byte public key and 32-byte report digest for
judgments, or A, public key and parent hash for assurances. The
binding is the BLAKE2b-256 digest of the complete signing message.
The only permitted response is the exact 64-byte signature. Validator
indices, epochs, revisions and tranches never create new rights.

## Archival availability

Use [custody](custody.xlls) with the assignment independently recovered
from the accepted state and the original ordered validator keys.
Authenticate origin identities, fork ancestry, time and audit outcomes
as described in [assurance](../assurance/README.md). Every operation
checks the persisted chain clock. Supply JAM seconds from a trusted
clock shared across callers. Reacquire after every change and serialize
serving against clock changes. An uncertain commit requires readback.

`Attach` and `Split` require a verified complete delivery, including
after expiry. Use `Split` before discharging a common audit hold.
`Audited` closes only the supplied origin. `Read` projects a fresh view
without extending retention. A successful read can still have no
eligible rows. Use the existing custody accessors to check serving
eligibility. Archive retention is indefinite, including closed fork
records. It confers no right to serve expired exports or completed
audit chunks. Physical pruning is deferred.

Use `@storage.custody.load` when a caller must distinguish absence
from failure. Supply fresh scratch disjoint from the output. A committed
lookup returns false only when both C and D are missing. It persists
the verified time even on absence. True publishes a verified view,
including expired or closed archives. A partial pair, malformed row,
insufficient scratch, invalid clock or uncertain transaction returns
none. Only true updates the output. Never reuse views backed by the
scratch after another attempt. The original `Read` still rolls back on
absence and returns none.

The C and D keys each append the same BLAKE2b-256 identity. Its
preimage is RXC2, core count, epoch length and assignment slot (u32),
core, validator index, original validator count and assigned shard
index (u64), report digest and all Ed25519 public keys in order.
Integers use little endian. Derive the shard from the accepted target
before checking either the identity or the proofs.

For pre-upgrade duties, reconstruct the original target from accepted
history and pass an explicit `@column.legacy(target)` copy to
`@storage.custody`. RXC1 uses the same fields with the old prefix
and no shard index. Its proof position equals the original validator
position. Use only `Read` and `Audited` with that copy. Existing split
duties retain independent audit holds and the original export deadline.
Service them only under their original identity. RXC1 cannot be renewed,
split again or counted toward a new assurance. Never fall back to RXC1
on an RXC2 miss. Obtain a fresh verified delivery for RXC2 even if the
numeric position is unchanged. No records are rewritten on upgrade.
Run `python3 -B verification/storage/native_custody.py` for Tiny and Full
restart checks. The [frozen columns](../verification/storage/legacy.py)
preserve RXC1 data from `0218dca` and RXC2 data from `69e245f`.
The host reconstructs the original pair of outstanding child duties
and checks both assignments through native cold reopens.

* C stores the identity, variable-length audit chunk, segment root,
  outer path, audit chunk digest, then one variable-length shard and
  inner path per export and proof page. Each path is a u64 length
  followed by length-prefixed nodes. Byte strings use the protocol
  natural length encoding. Recovery verifies all proofs.
* D stores the identity, u64 deadline, u64 count and each 32-byte
  origin plus a one-byte closure flag. Recovery counts open duties.
  Both rows end in a BLAKE2b-256 checksum.

Keep the target and all inputs alive, separate from scratch. Provide
one row descriptor per shard and enough path descriptors for the
shared outer path and every inner path. Size the data buffer for C,
both duty buffers for 80 plus 33 bytes per origin, and obligation
slots for the complete history including any new children. The
returned view borrows the target and workspace.

## Local GRANDPA signing

Use `rx-storage:votes` only after verifying the electorate, local role,
round decision and candidate on the accepted chain. The backend treats
keys, commitments and signatures as opaque bytes. The role verifies
every response against the original message before completion, verifies
cached signatures again and checks current authorization before release.
Use a single durable store per signing identity on this chain. Restoring
an older database or running independent copies can permit double votes.

In the same write transaction as the heads revision, call
`@votes.activate` with the verified `%ActiveRound`. Roll back the entire
transaction on failure. Initialize once at set 0 round 1. Advance to
a higher local round with the same authority or to round 1 of the
next set with its new commitment. Receipt of newer votes alone does
not advance the local selector. Use `@votes.current` for exact
comparison inside a transaction. The authority commitment is
BLAKE2b-256 over ASCII RXGA1, genesis hash, u64 set, change anchor
signed header hash and posterior root, u16 validator count and ordered
Ed25519 public keys. All integers use little endian.

Supply independent heads scratch and a 246-byte row in `%VoteSpace`.
Keep inputs separate from both. The response borrows the row.

* `@storage.vote` checks the current eligible heads and revision,
  genesis and active selector before reserving. Only `Acquired`
  authorizes one signing request. A primary (0) is optional. A prevote
  (1) must complete before precommit (2). Moving forward closes
  outstanding earlier replies, even for an overlapping key.
* `@storage.vote.complete` requires the original acquisition revision
  and a verified 64-byte signature. Never retry signing on uncertainty.
  Use `@storage.vote.read` for historical readback of an exact intent
  even after handoff. Its heads argument grants no authority.
  An unresolved reservation stays pending.
* F stores RXGF1, genesis, u64 set and round, and authority. W plus
  the signing key stores the echoed key including prefix, u64 set
  and round, phase byte, u64 acquisition revision and completion byte.
  Both rows end in a 32-byte BLAKE2b-256 checksum. G plus the signing
  key, u64 set and round and phase byte identifies an RXR1 reservation.
  Its binding is genesis, authority and BLAKE2b-256 of the entire
  [RXGV1 message](../finality/README.md), including the posterior root.

## Received GRANDPA votes

`rx-storage:ballots` retains signed RXGV1 prevotes and precommits
independently of local signing. Supply a verified ordered electorate
for the requested chain and set, including for historical evidence.
Before calling the delivery API, check that the signed header belongs
to the accepted chain within the authorized set interval. Defer unknown
headers until retrieval. A different posterior root on a known header
can establish equivocation. Apply peer admission and round limits.
The archive bounds votes per round, with no bound on retained rounds.

Use one local writer coordinator. From acquisition through bounded
external signing and completion, serialize all revision changes,
including unrelated ballot admission. Bound queued input and apply
backpressure. Never hold a SQLite transaction across signer I/O.
An independent revision change invalidates the response even when
both heads stay the same. A successful completion records a verified
signature only. Drain queued evidence, then recheck the selected
chain, authority, phase and combined round safety before publication
or progression. Suppress stale or unsafe results. On timeout resume
queued work and leave the reservation pending. Never sign again for
that identity. Verified catch-up can still advance the round.

* `@storage.ballot` authenticates a complete wire before taking the
  write lock. It compares the exact heads revision and genesis, including
  while voting is disabled. A new distinct vote advances the revision
  once without changing eligibility or the active signing round.
  Refresh the expected heads after changes. A verified duplicate or
  third target succeeds without changing the first two targets or
  advancing the revision. Reopen and read back after uncertain commits.
* `@storage.ballots` verifies both lists in a single snapshot. It
  returns voter order and then arrival order within each pair. A
  conflicting posterior root on an identical header counts as a
  second target. The caller must resolve ancestry and audit status,
  combine local and incoming evidence, and enforce the round-wide
  fault limit before voting or adopting a proof. Missing blocks do
  not erase signed statements. A failed read must halt adoption.

Supply independent heads buffers in `%BallotSpace` for both calls.
Delivery requires `row` as large as the longest wire (87,192 bytes
suffices). Recovery borrows `messages`, `bytes` and `hashes` from the
caller. Allow up to twice the voter count per phase, one 32-byte
`%BallotHash` per stored statement and space for the sum of their
wire lengths. Keep inputs and all buffers disjoint.

The manifest key is L followed by u64 set ID and u64 round. Its
value echoes the key, then stores BLAKE2b-256 of genesis and all
ordered keys, one count byte per position for each phase (prevotes
first) and a BLAKE2b-256 checksum. Immutable wire keys append a u16
position in the combined counts and a zero-based rank byte. Integers
use little endian. Recovery checks every possible position, including
unexpected rows when a manifest is absent. This detects individual
missing rows. Removal of an entire round including its manifest, or
rollback of a database, requires independent backup integrity checks.

## Reopen replay

Follow the [signed replay setup](../verification/stf/README.md#complete-signed-block-replay)
for the pinned vectors and the [signed forks setup](../verification/chain/README.md)
for the verifier and Node.js test identities. After `make storage-sqlite`,
run these commands sequentially on merged master in one checkout.
The public fixture generator shares a linker output. Use a separate
process for each profile so the verifier initializes the matching ring.

```sh
python3 -B verification/storage/durable.py build/conformance tiny --level 0
python3 -B verification/storage/durable.py build/conformance tiny --level 3
python3 -B verification/storage/durable.py build/conformance full --level 0
python3 -B verification/storage/durable.py build/conformance full --level 3
```

Tiny reads each trusted genesis and applies all 1,000 pinned signed
transitions across eight families. The next step uses only the map,
rebuilt root and signed history recovered after closing and reopening
SQLite. Complete maps, roots and transition facts are checked against
the historical replay oracle. Full uses public test identities with
1,023 validators, fallback and ticketed schedules, and two competing
branches per schedule. It compares every posterior root with the
independent Python trie. Both profiles check exact wire bytes,
sealers and executed report lists after every reopen.

The script reports closed database sizes before temporary cleanup.
Budget for the sum of all complete snapshots, links and indexes,
plus transient journal space. Historical forks, dispute evidence,
closed obligations and authenticated availability bytes remain
archived. This backend has no physical pruning policy.
