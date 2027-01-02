<!--
Copyright (c) 2026, 2027 ragnarox contributors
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

### Reordered public Tiny validators

For the isolated epoch image, call
`inspect(rows, level, True, expected_genesis=PIN, rotating=True)` with
the trusted epoch fixture hash. The default CLI retains the original
fixed genesis and set-zero checks. The rotating verifier follows the
verified C(8) state on each branch. A change block can be signed by
the outgoing voters. Its descendants require the new set. Only a
finalized order change starts a new set at round one. The verifier
checks the RXGA1 commitment against the change block and original
Ed25519 identities. Membership replacement is outside this fixture.

The returned `rosters` maps integer set IDs to lists of original owner
positions in voting order. The owner `position` stays fixed. Rotating
panel reports prefix each missing ballot and below-threshold entry
with the set ID. These checks cover stored commitments and signing
addresses. Native replay remains responsible for the state transition
and consensus decision.

### Archive checks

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

## Cold recovery without new local signing

Use two stopped panels in position order. The earlier panel may have
unequal finalized heads. The recovered panel must pass normal agreement.

```sh
python3 -B verification/storage/restart.py build/recovered --panel --level 3 \
    --before build/stopped --require-votes --unchanged-signing --backing require
```

Repeat at level 0. The optional unchanged-signing check compares all
local vote and proposal bindings, responses and the vote watermark
against the earlier copy. It rejects even a new pending reservation.
It cannot detect a callback that leaves no durable trace.

Use `--backing report` to list verified votes in the recovered panel
without matching completed local responses. The unbacked field groups
[set, round, phase] by the signer's public key. It includes evidence
from compact proofs. A pending binding does not count. The panel first
rejects conflicting signatures at the same address. Use `--backing require`
to reject any such gap. Both options leave the missing peer ballot
report independent. A validator can catch up through a proof without
receiving every skipped round's individual ballots.

For example, restoring an earlier signer copy alongside later peers
can leave signatures visible only on those peers. Even successful
finality recovery cannot establish that the restored signing ledger
is current. Never resume signing from such a copy.

## Single-report Tiny audit replay

Use the stopped public fixture with one assignment on core 1 in slot 2
and its accumulated report in slot 3. Run this offline after the normal
verification dependencies are built. It links the repository verifier
with the offline Cargo build of the Bandersnatch library. Repeat with
`--level 0` and on each of the six owner directories.

```sh
python3 -B verification/storage/test_audit_replay.py
python3 -B verification/storage/audit_replay.py PANEL/5 --level 3
python3 -B verification/storage/audit_replay.py PANEL/5 --level 3 --before PANEL/stopped --trace PANEL/5.err
```

The optional earlier copy must belong to the same owner. It may predate
the release. A pending intent must stay pending across a stopped restart.
The optional trace is the diagnostic binary stream of little-endian
64-bit monotonic milliseconds, revision and evidence count followed by
four 32-byte hashes for best, finalized, release and posterior. Omit
this option for ordinary stderr. The replay verifies sampled counts and
heads against the retained log. A null observation means unknown. A
sample cannot establish the exact time of an intervening transition.

The verifier checks the fixed signed target and posterior, retained
ancestry, prior assignment and validator keys, seal, entropy proof,
initial draws, core set signatures and distinct signed judgments. It
binds the canonical report to the retained accumulation fact. This is
evidence replay. It does not retrieve the bundle, repeat the service
execution or prove that the local signer ran exactly once.

Five positive judgments from distinct prior validators establish the
quorum route. No ready tranche is assumed. The verifier counts both
signs independently and reports mandatory escalation on any negative
and disregard on two negatives for this accumulated report. Local
signing in this fixture is limited to positive direct evaluation.
The output identifies the first durable finality decision separately
from observations of selection and finality. Run the ordinary panel
checks as well to compare ballots and finality across owners.

For the four [RXJ1 scenarios](../../node/AUDIT.md#six-independent-owners),
wait for the online driver to finish and stop all six nodes. From the
repository root, use the matching output directories and repeat at
level 0. The offline checks do not read the driver's report.

```sh
for scenario in absent pending missing mismatch; do
  python3 -B verification/storage/audit_panel.py "build/${scenario}611" --case "$scenario" --level 3
done
```

The panel compares the signed bodies across owners, verifies each
local signing state and checks the sampled selection and finality
order. It compares all rows on validator 5 across the interrupted
signing restart. Missing and altered work both leave six announcements
without judgments or a selected release. Their identical outcomes do
not identify which input the controller supplied. Use the single-owner
check for partial traces and other fixtures with the same release.

## Isolated native journal fixture

Run `python3 -B verification/storage/test_native_stopped.py` after setup.
The test builds disposable journal bytes using Python and exercises
`read_native_stopped(directory, store_id=..., trusted_tip=...)` separately
from the SQLite command line above. The caller must wait for owner exit,
supply a private directory under trusted parents and provide independent
immutable bytes for the full-mode StoreID and the exact RXT1 head.
The caller owns trust provisioning and the binding to the expected
instance, genesis, profile and validator position. Never take the expected
head from the directory under inspection.

The reader locks the outer directory and requires its sole entry to be
`db`. It then locks `db/lock`. Both locks are exclusive and nonblocking.
Only the empty gate, log and tip are accepted inside `db`.
It verifies the complete journal up to exact EOF, including overwritten
rows. Even an empty log needs its own explicitly trusted generation-zero
tip. Pending files and later generations fail. No files are repaired.
The resulting byte map can be passed to the separate logical checks in
`inspect`. Journal verification alone cannot authorize signing or detect
rollback of both the archive and the caller's trusted inputs.

For a disposable stopped capture, pass `include_files=True` to return
`(rows, members, sizes)`. The `members` and `sizes` maps use the relative names `db/lock`,
`db/log` and `db/tip`. Each size counts bytes in the corresponding raw
member. The reader retains the verified bytes during replay under both
locks. Use those bytes for checksums and copies. The default returns
only rows and does not retain the complete log.

## Offline owner-five capture

Run `python3 -B verification/storage/test_stopped_capture.py` after setup.
The unsigned synthetic fixture exercises a private, stationary directory
under trusted parents after all owners have closed. The historical
SQLite replay command and its `SHA256SUMS` format remain separate.

Call `stopped_capture.read_capture(root, pins=..., manifest_digest=...,
max_bytes=...)` with three externally retained `(store_id, trusted_tip)`
pairs keyed by `stopped`, `partial` and `5` (final), and the independent
32-byte SHA-256 digest of `manifest`. The controller binds these inputs
to owner five, its profile and each session before inspection. The same
identity must persist and each later log must contain the entire earlier
log as its prefix. A read-only session can repeat a head.

The root contains the three phase directories, nine diagnostics and
`manifest` only. The manifest begins with ASCII `ragnarox/owner-5/v1`
and a single LF. Each entry consists of the ASCII relative name, NUL,
an unsigned little-endian eight-byte length and 32 raw SHA-256 bytes.
The 18 entries have this fixed order.

1. For each phase above, in order, prefix `db/lock`, `db/log`, `db/tip`
   with the phase name and a slash.
2. Append `5.raw`, `5.err`, `shards.json`, `receipts.json`, `lifecycle.json`,
   `bundle`, `layout`, `epoch` and `report.json`.

`max_bytes` bounds the sum of those 18 lengths. The fixed-size manifest
is checked separately. Budget additional memory for replay and row maps.
The returned `archives` maps each phase to its rows. Use `members` for all
subsequent byte inputs, including the `5.err` trace. Both mappings retain
immutable data. This verifies capture integrity only. Signed history,
diagnostic semantics and finality require their own checks.
