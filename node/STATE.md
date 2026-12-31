<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Read-only Tiny state traversal

The opt-in recovery image runs [CE 129](../network/STATE.md) between
two independent Ragnaröx processes on the required 5 → 1 grid edge.
Use a stopped [RXJ1 pending panel](AUDIT.md) with slot 3 finalized
and distinct catalog revisions on 5 and 1. Keep the original layout,
both public configurations and both owner directories together.
After the public Tiny build, run from the repository root.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_recovery_only -Dnode_state_probe --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/state-probe
XLLC=$PWD/build/xllc python3 -B verification/node/statepage.py build/state-probe build/pending611 --level 3
```

Repeat with `-O0` and `--level 0`. The harness verifies stopped archives,
copies the databases into separate private directories, and replaces only
the loopback ports. Both processes run with an empty PATH. Each restores
its own signed history and votes and binds the finalized header, hash and
posterior root to its own catalog revision. Only the authenticated peer
can exchange pages. The diagnostic loop excludes block fetching, voting,
authoring and custody work. The branch store refuses writes.

The first run stops both owners after one verified page. The second
injects a different local revision into the second response check, rejects
the stale token, clears the prefix and starts again from zero. A lost
generation or expired fetch ends the traversal. The successful run checks
all 19 ordered entries against the local snapshot, releases both views
and discards staging. No state is installed. The harness compares the
entire SQLite file after each shutdown.

Each 128-byte diagnostic on stderr contains the peer key, finalized hash,
posterior root and four little-endian u64 fields for local revision, proof
bytes, pair bytes and cumulative entries. The server reports its full
entry count with zero lengths. The client reports three zeros for the
stale rejection. The seven verified pages total 15,418 pair bytes.
The 5,120-byte value travels alone with 704 proof bytes, 5,153 pair
bytes and two four-byte lengths. Only a singleton can exceed the 4,096
byte request budget. Proof and pair frames remain capped at 31,808 and
262,144 bytes, with 65,536 bytes of private staging. The final 128-byte
proof covers an empty suffix.
