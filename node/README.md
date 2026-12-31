<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native Tiny node

The node opens only the public [Tiny report
branch genesis](../network/VALIDATORS.md#signed-report-branch). The
native executable owns the writer and optionally pumps two loopback
listeners. Signing, authoring and block import are pending. It refuses any
catalog after genesis until signed history and safety recovery land.

## Build and exercise

Run from the root with the usual xllc, C and Rust build dependencies.
The offline fixture generator uses Python and Node.js and the existing
public Bandersnatch and BLS examples. No interpreter runs in the node.

```sh
make node
cargo fetch --locked --manifest-path lib/crypto/bandersnatch/Cargo.toml
CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --example public
python3 -B verification/node/public.py build/public-tiny
python3 -B verification/node/lifecycle.py build/ragnarox build/public-tiny
mkdir -m 700 build/node-0
build/ragnarox init "$PWD/build/node-0" build/public-tiny/0.rxn
build/ragnarox run "$PWD/build/node-0" build/public-tiny/0.rxn
```

The lifecycle test copies just the executable and two supplied public
configurations into a fresh runtime directory and clears the child's
environment except for an empty `PATH`. The process needs no checkout,
compiler or helper executable.

Generate each configuration once. Choose one position from 0 through
5 and a separate private, absolute directory for each node. Use only a
local filesystem with directory locks. Keep the directory, its contents
and the configuration under the operator's control. Do not move or
replace files while the node runs. Public test positions are reproducible
by anyone and unsuitable for production.

The `init` command exclusively creates `node.sqlite`. It exits only
after checking the initial rows and closing the store. A failed
initialization may leave a partial directory. Preserve that directory
for inspection and use a fresh directory for a new fixture. The `run`
command requires the existing archive. It prints `ready` after
recovery. Send SIGINT or SIGTERM, wait for exit status zero, then use
the same `run` command to reopen. Both commands take a nonblocking
exclusive lock on the directory before opening SQLite and release it
after SQLite closes. Every writer must cooperate with that lock.

## Identity and recovery

The binary configuration is the four bytes `RXN1`, one unsigned public
position byte and a canonical [RXB1 record](../storage/record.xlls).
The record binds Tiny geometry, the exact genesis header and its
19-entry posterior. The node checks the pinned header hash, recomputed
trie root and state commitment in the header. The position selects the
public validator at that ordered index.

Initialization imports the anchor through the SQLite-backed `%Store`,
then inserts the 32-byte BLAKE2b-256 digest of the complete configuration
under the four-byte key `RXN1`. A missing marker fails recovery even if
the initial block was committed. Reopening checks this binding, the
custody clock, revision, eligibility, both heads, acceptance index,
link and posterior before exposing readiness. No missing row is rebuilt
from configuration on restart.

## Optional loopback listeners

The node build links the pinned Google QUICHE adapter, its BoringSSL
dependency and SQLite directly into the executable. The build downloads
and verifies Bazel as described in the [transport build guide](../network/transport/README.md).
The separate verification library is unnecessary at runtime.

Supply the same public layout file to all six processes. Each process
selects its two ports from its own bound identity. Omit the option for
offline recovery. The following example reserves ports 31000 through
31011 by convention. Choose a free range on your host.

```sh
python3 -B verification/node/layout.py build/public-tiny/local.rxl 31000
build/ragnarox run "$PWD/build/node-0" build/public-tiny/0.rxn --loopback build/public-tiny/local.rxl
```

The layout contains the four ASCII bytes `RXL1`, twelve distinct LE16
ports in 1024 through 65535, then the exact six framed public identity
records from [identities.py](../verification/network/identities.py).
The first six ports select JAMNP-S listeners in validator order. The
remaining six select separate local evidence listeners in the same
order. Both bind only IPv6 `::1`. The node verifies the complete
2400-byte public identity section against its pinned BLAKE2b-256 digest
before binding. All fixture seeds are public. The layout is a local
address override and never changes the chain's validator metadata.

The optional listener check starts six processes from a disposable
directory with empty PATH. It checks all twelve port bindings, explicit
shutdown and restart, damaged profiles and a busy second socket.

```sh
python3 -B verification/node/listeners.py build/ragnarox build/public-tiny
```
