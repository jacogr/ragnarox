<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline Tiny restart checks

Use this opt-in probe only with stopped, clean public Tiny archives.
The offline controller must wait for process exit before copying a
directory. Never copy a live SQLite file. The probe acquires the same
nonblocking directory lock as the node, refuses journal and WAL side
files and reads an immutable SQLite snapshot. It never writes the
database. Keep saved summaries outside the node directory.

After setup, verify the checker independently with
`python3 -B verification/storage/test_restart.py`. Use the same public
fixture as the [node lifecycle test](../../node/README.md).

```sh
python3 -B verification/storage/restart.py build/stopped/0 --save build/old.json
python3 -B verification/storage/restart.py build/restarted/0 --before build/old.json
python3 -B verification/storage/restart.py build/stopped --panel --require-votes --level 0 --save build/panel.json
python3 -B verification/storage/restart.py build/restarted --panel --require-votes --level 3 --before build/panel.json
```

The two inputs to a restart comparison must be successive snapshots
from the same run. Each panel contains positions 0 through 5 in numbered
subdirectories. The level selects the linked Ed25519 verification build.
It is independent of the node build. Python, the compiler and test
fixtures are used only during offline verification.

Every RXB1 map is decoded in strict key order and recomputed with the
independent trie oracle. The checker verifies the signed header hash,
link, parent root and insertion index. It checks finality ancestry,
selector and journal references, high-water marks and reservations.
It reconstructs local RXGV1 vote messages and verifies signatures from
local rows, peer ballots and compact proofs. The panel requires one
finalized identity and agreement on every overlapping signed record.
Different best heads are reported. The optional vote requirement rejects
an empty voting history. The missing field lists absent peer ballots
by receiver, each as [round, phase, sender], where phase 1 is prevote
and phase 2 is precommit. It compares with the senders' completed local
reservations. Delivery gaps are evidence for investigation and do not
establish a cause. The below_threshold field reports each receiver's
[round, phase, distinct voters] where fewer than five voted. Five votes
alone cannot establish support for any particular target. An open round
can legitimately have a shortfall at the time of capture.

A second snapshot must retain every old block and decision, preserve
completed responses and keep pending bindings unchanged. A best-head
change may follow a fork. Finality cannot revert. The panel checks for
conflicting signed votes across all retained evidence, including peer
copies of the same message.

Scope is the fixed Tiny report genesis, electorate zero, six unchanged
public positions and non-equivocating fixtures. The checker validates
proposal bindings against indexed wires but does not independently
replay STF, validate block seals, derive authority transitions or
implement GRANDPA proof admission. It cannot detect evidence absent
from every retained snapshot. A passing audit does not confer signing
authority or establish network liveness.
