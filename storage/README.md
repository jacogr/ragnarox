<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local storage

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
mode. Write transactions use `BEGIN IMMEDIATE`. Lock contention is an
explicit failure. The adapter owns the entire database. It accepts exactly one schema
object, `CREATE TABLE rx(k BLOB PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID, STRICT`.
Open acquires a writer lock for creation and exact schema validation.
Incompatible tables, other objects and triggers cause rollback. The
adapter never migrates an existing database or adopts another schema.
Keep other clients from changing the schema after open. Strict columns
require binary keys and values. Insert-only writes explicitly ignore
key conflicts and require one inserted row for success. An explicit
rollback discards the entire transaction.

After `make storage-sqlite`, run
`python3 -B verification/storage/transactions.py`. This compiles the
native adapter and uses a temporary database per optimization level.
Checks include two competing writers, a reader blocking commit, rollback
after a duplicate insert, read-only refusal, binary values, insufficient
space and reopen.

The independent [Verify storage](../.github/workflows/verify-storage.yml)
workflow runs these checks on Linux x86-64 and ARM64 after each push to
master. Pull request checks and ordinary setup omit this optional build.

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
