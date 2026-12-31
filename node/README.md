<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native Tiny node

This first lifecycle increment opens only the public [Tiny report
branch genesis](../network/VALIDATORS.md#signed-report-branch). The
native executable owns the writer and waits for shutdown. It has no
listeners, signing, authoring or block import yet. It refuses any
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
