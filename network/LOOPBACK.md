<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Six Tiny peers on IPv6 loopback

Prepare the [signed replay inputs](../storage/README.md) in
`build/conformance` and initialize the [optional adapter](transport/README.md).
Use only public test identities. Run from the repository root on Linux or macOS.

```sh
make setup
make storage-sqlite
CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --lib --example public
make network-transport
export XLLC="$PWD/build/xllc"
export RX_ADAPTER="$PWD/build/network/librx_transport.so"
export RX_IDENTITIES="$PWD/verification/network/identities.py"
python3 -B verification/network/mesh.py "$RX_ADAPTER" "$RX_IDENTITIES"
```

Pass `--vectors PATH` for another location of the same pinned inputs.
The runner creates fresh directories under `build/` at each of
`-O0` and `-O3` and removes them on exit. Allow local UDP sockets.
No external peer, real credential or production service is involved.

## Schedule and checks

One Python process schedules six independent nodes. Each starts from
the configured [report branch genesis](VALIDATORS.md#signed-report-branch)
and owns a transition engine, accepted history, SQLite archive, custody
and audit data, and separate standard and local listeners. They share
compiled code. Each listener pins the other five public identities.
Remote messages use authenticated QUIC streams. Self-delivery enters
the same handler locally. The xllc driver owns framing, peer admission
and stream lifecycle.

1. Author one imports the first signed block. A pinned peer sends a
   syntactically valid CE 128 reply with an altered seal. Node zero
   must reject it with its map, root and ancestry unchanged.
   For regular synchronization the peers exchange UP 0 handshakes
   and an announcement, then request a CE 128 page on the same link.
   The receiver independently verifies and executes every block.
2. Node five closes its standard listener. Author two includes the
   guarantee. Five online nodes retrieve CE 137 shards from guarantors
   zero and three and send CE 141 assurances in reverse signer order.
3. Author three includes the admitted rows. Node five opens a fresh
   listener and catches up from slot one in a single two-block page.
   It reconstructs the package from three CE 138 responses. Each other
   peer checks its CE 147 recovery against the reconstructed bytes.
4. Each node distributes its local CE 240 announcement and standard
   CE 145 judgment. All six views must remain pending after the
   announcements and pass after the judgments. Compare each local
   identity against its pin and every other replay field across peers,
   including all six distinct statements of each kind.

The author checks an independent commitment. After import and storage
reopen the runner compares each receiver's complete 19-record map and
root with the author's. No receiver uses that comparison data to
construct its transition. The final slot-three root is
`0154fe908429502cbdfc1e5fbe742b1f9ae085af5f1d7672c140066bb17b8782`.

This schedule covers one Tiny branch, a single report and deterministic
message ordering. The separate Full fixture exercises signed replay.
The runner does not simulate process crashes, discovery or Internet peers.

## Local finality, catch-up and fork recovery

After the same setup, run the extended schedule with

```sh
python3 -B verification/network/consensus.py "$RX_ADAPTER" "$RX_IDENTITIES"
```

This includes the entire mesh exercise. Each node reconstructs its
chain and authorities from all indexed SQLite snapshots at a single
revision. It compares the ordered signed wires, header hashes and
posterior roots with its local accepted history and binds the audit
inputs to the actual slot-two state and slot-three import. The only
available report in this fixed fixture is at slot three. The empty
audit views for the other slots depend on that fixture layout.

The local profile carries CE 241 votes, CE 242 justifications and
CE 243 catch-up proofs. Five peers sign both phases of round one,
compare independently built justifications and finalize slot three.
The sixth peer skips those votes and the next round. It rejects a
damaged round-two catch-up signature while still on genesis, then
adopts the valid two-phase proof. All six must reach round three
in set zero with the same eligible best and finalized header and root.

Close all coordinators. Peer zero serves a signed slot-four sibling
on an isolated branch from genesis. The other five fetch it via UP 0
and CE 128. Compare every independently executed sibling map and
root. Import invalidates eligibility. Fresh coordinators reconstruct
the complete fork, replay the journal, run strict selection and restore
eligibility without moving finality. Verify both stored targets and
the round again. The restart retains the local accepted wire list and
audit transcript in the test process. SQLite holds the posteriors,
heads, signer records and decision journal.

## Complete schedule and cold restart

After the same setup, run the complete fixture with

```sh
python3 -B verification/network/loopback.py "$RX_ADAPTER" "$RX_IDENTITIES"
```

This includes synchronization, audit, finality, the competing branch
and journal replay above. Each node derives all three newly finalized
targets in order. Even after reaching the tip, it must be able to
publish the exact share for each earlier target. For every target,
deliver a corrupted CE 244 share first and require a reset without
crediting any signer. Collect the six valid shares at peer zero,
then distribute one CE 245 aggregate to all six peers. Compare the
complete signer list and bytes at each destination. This uses the
local test profile and public enrollment only.

After coordinator reopen, compare all 18 individual releases with
their original bytes. Permit only inspection and release from completed
records on both restarts, so a new signature cannot mask a missing
record. Close the parent sockets and writers, then
start a new Python interpreter at the same build level. It receives
only directory paths, public configuration and the optimization level.
Each node reads its own SQLite archive in insertion order. Execute
all signed wires from configured genesis and compare all 19 records
and roots in each of the 30 snapshots, including the sibling. Rebuild
the audit openings and verify the twelve saved signed statements per
peer. Check the journal, round, best and finalized identities again.

New listeners recover the package from historical custody via CE 138
and repeat both BEEFY exchanges for every finalized target. The
saved package and share bytes serve only as comparison data. The
numbered statement files are a local test transcript. This covers
a clean restart of the six-peer schedule in a separate process.
It does not cover abrupt termination during a write, persistence of
all volatile inboxes or six independently scheduled OS processes.

## Connectivity fixture

The [separate topology exercise](CONNECTIVITY.md#public-loopback-exercise)
covers epoch changes, grid forwarding, crossed dials, metadata checks
and guest reservations using synthetic history and public identities.

## Interoperability limits

The [stream profile](STREAMS.md) records the pinned JAMNP-S revision
and the incompatible messages kept on a separate local listener.
The [CE 129 exchange](STATE.md#public-loopback-exchange) checks state
range proofs separately. The mesh uses a fixed public roster and
scheduled pairs. It omits grid forwarding, dynamic previous/current/next
membership and dialing, metadata-based discovery and actual builder
slot reservation. The builder suffix is a negotiation preference.
The exercise makes no claim of general JAM peer interoperability,
production credential handling or Full-scale network behavior.

## Interrupted recovery on caller-driven sessions

With the same signed fixtures and SQLite setup, run the opt-in exercise.

```sh
python3 -B verification/network/recovery.py "$RX_ADAPTER" "$RX_IDENTITIES"
```

Five voters finish the first round and supply two sets of signed votes
for the next round. The late peer receives no ordinary votes. Separate
pinned listeners join after the votes. A new receiver starting at genesis
gets only a finalized anchor in its UP 0 greeting. It requests descending
CE 128 pages of one block each, disconnects after the first page and
discards the partial walk. The replacement connection must send a new
greeting before the receiver can restart. It imports the three missing
blocks parent-first, verifies each seal, executes the STF, reopens a
fresh SQLite archive and compares the resulting rows and posterior.

The audited sixth coordinator checks CE 243 on the local profile. A
damaged signature must leave its round and anchor unchanged. Only a
matching two-phase proof delivered on another authenticated connection
can move it to round three. The original signed fixture then checks all
six durable decisions again after the competing branch and reopen.

This checks protocol delivery in one test process. The independent
genesis replay and the audited coordinator use separate SQLite archives.
It does not demonstrate process restart or generate signatures for a
live node. Those checks belong to the standalone node exercise.

## Replay captured Tiny audit shards

Follow the [Tiny recovery instructions](../node/AUDIT.md#recovery-from-three-distinct-assurers)
to build the diagnostic node with public test identities and run the
[shard panel](../verification/node/shardpanel.py). Keep its stopped
output directory intact. The verifier can replay the same capture at
both optimization levels.

```sh
export XLLC="$PWD/build/xllc"
python3 -B verification/network/receipts.py build/shard611 --level 0
python3 -B verification/network/receipts.py build/shard611 --level 3
```

The verifier checks owner five's stopped, partial and final archives
with the [storage verifier](../verification/storage/audit_replay.py).
It compares the binary event log with the recorded CE 138 request,
chunk and justification bytes and the sampled heads. It uses the
original core-one assignment and the five signed assurances to bind
each reported peer key to its historical position.

The controller records each launch before starting the process.
The verifier checks both sessions against those timestamps. The
original replies must be acquired again after restart in either order. Only the
three responses from the last process supply the reconstructed bundle.
An independent Python decoder checks the tagged Merkle paths and uses
direct polynomial interpolation. The native decoder uses the same
captured inputs. Both must recover the canonical 265 bytes in every
arrival order. Partial sets must withhold output. Duplicate positions,
changed identities, malformed bodies and altered proofs must fail.

Finally, the verifier uses the slot-one services and commitments to
execute the recovered package again. It checks the resulting signing
message and the exact recorded judgment without generating a signature.
The JSON output includes the judgment revision and the time before the
first guarantor restart in milliseconds. The journal revision of the
fifth distinct valid positive must precede observed selection. Selection
and finality revisions come from head samples and can lag the changes.
The replay checks application events and their association with public
peer identities. The panel supplies transport authentication. Keep these
tests outside normal CI.

The initial archive must contain only genesis and slot one in its history,
with no audit evidence or signing records. The verifier checks the sampled
revisions against each owner restart, allowing ties within a millisecond.
For peers four, zero and three it bounds the launch time by the first
sample containing a delivery from that peer. A relayed statement bounds
the forwarder's launch. If a bound is missing the replay fails without
reporting a lead.

Run the following check on the stopped panel to repeat three rejection
tests. It recomputes the checksums on private copies after substituting
the partial archive for the initial stop, delaying the restart past
a sampled advance or delaying both guarantor launches past their deliveries.

```sh
python3 -B verification/network/receipt_checks.py build/shard611 --level 0
```
