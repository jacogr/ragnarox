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
