<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Six local Tiny validators

Use a fresh, short output path for each run. Each process owns its SQLite
archive, standard QUICHE socket, local evidence socket and private MCP
socket. All network endpoints use IPv6 loopback. The public fixture
contains deterministic signing material. Never use these identities
outside local tests.

## Reproduce the outage

Run from the checkout root after building the [public fixture](README.md).
The external observer needs the pinned MCP SDK in `build/mcp-env`.
For a prepared checkout one command runs the complete test.

```sh
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/panel
```

The Python driver copies only the executable and public inputs into a
fresh directory and runs each owner with an empty PATH. It writes one
RXL1 layout with a future Unix timestamp in seconds encoded as LE64.
Each owner computes its own six-second slots relative to that timestamp.
The controller schedules starts and stops from wall time. It never gives
an owner a block, parent, vote, selected tip or protocol decision.

| Seconds from epoch | Event |
| --- | --- |
| 10 | Six independent MCP clients check a common finalized header. |
| 16 | Validator 5 stops. Save its closed archive under `stopped/`. |
| 27 | The five survivors must demonstrate later common finality. |
| 34 | Validator 5 reopens its own directory and catches up from peers. |
| 38 | One client stops reading. Check advancing finality and reconnect after eviction. |
| 84 | Verify all six finalized slot 11, exact ancestry and bounded state changes. |
| 105 | Stop all six and verify immutable history and signing records. |

The SDK transcripts are in `observations/`. The stopped verifier checks
the entire signed path and durable vote coverage, writes `report.json`
and preserves the archives for independent inspection. Compare common
headers and posterior roots. Revisions and the number of duplicate
signatures in durable evidence can differ between owners.

## Additional schedules

```sh
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/fork --scenario fork
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/control --scenario continuous
```

The fork starts only validator 1 until 8.8 seconds. The five others
start after it has shut down. Their slot 2 proposal extends genesis.
Validator 1 rejoins at 21 seconds. All six must finalize the same
branch through slot 11 at 90 seconds, allowing 24 seconds after the
last supported proposal for the votes to arrive. Only validator 1 retains the
losing slot 1 proposal. Its isolated prevote is the only permitted
gap in peer evidence. The continuous schedule keeps all six available.

To reproduce an interruption during synchronization, request one block per
page and space out imports from the staged suffix in an explicit test build. The event loop
keeps servicing sockets and shutdown while it waits. The normal build
has no such delay.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_sync_pause --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/paused --scenario partial
```

Validator 5 stops 850 ms after its first restart acknowledges readiness.
Check that best advanced from slot 2 to slot 3, finality stayed at slot 2
and the signing record is unchanged. At 46 seconds reopen that same
directory. All six must again converge at slot 11.

These are wall-clock tests. A machine unable to meet the schedule may
miss a slot or the intended interruption and fail the run. Preserve the
transcripts for diagnosis. The initial Tiny fallback epoch, bounded
in-memory history and separate local finality wire are test limits.

## Observed reference runs

Local ARM64, O3, public Tiny profile. The ordinary and interrupted
schedules both finalized
`93f2c7befcf94b411eb4645637c05f26bd426e10f6ae597cd5defcd9d608baaf`
with posterior root
`390ec9a3564ca1541a5898409ca5417ebed9962a7b3a68e7c96b6d5487f7f924`.
The ordinary observer confirmed common slots 1, 4 and 11. The healthy
client completed 28 reads while its peer stalled for 30.3 seconds.
The interruption retained the exact four local vote records, five
decisions and 24 ballots at the intermediate stop. The recovered owner
ended with 124 ballots and the six archives covered all 620 remote votes.

The O0 scheduled fork finalized
`9d756693fd1e195445af94cde38db1cd63eb9fbae094ee8b1339b5898ea21fb2`
with posterior root
`6d82369cc4ded1f160efc2f2edc1750c32a3fca25bc450036ff62ae57d21e733`.
The losing proposal was a separate signed child of genesis.

## Cold peers

Start with fresh public test directories. All six owners start, validator
5 stops at 16 seconds and the other five run until 92 seconds. No process
remains online. Restart the same directories twice for 22 seconds with
fresh ports and the original epoch. Both starts require best and finality
at slot 11, identical proposal and vote reservations, unchanged signing
watermarks and preservation of every ballot and decision prefix. No
controller supplies a proof or a chain target.

```sh
python3 -B verification/node/cold.py build/ragnarox build/absence --live build/ragnarox build/public-tiny
```

The owner verifies the cursor history before reconstructing a proof.
It skips cursor-only links and reopens the two signed ballot lists for
a local compact commit. A received catch-up link already contains both
lists. Before retaining either form, the owner verifies the electorate,
round, signed target and completeness against its finalized branch.
The evidence step runs before import. After a successful import, the
driver scans the peer lanes again before voting. This pass ends after
at most six delivered tokens or one complete scan without a delivery.
It does not delay a voting decision for a fixed time or assume a proof
will arrive. Normal voting ticks are 100 ms apart.

A proof delivered later may follow a legitimate local prevote on a
current signing ledger. In a separate loopback control with the proof
delayed by 1.2 seconds, validator 5 cast one prevote and then finalized
slot 11. With no proof, it imported through 11 but stayed finalized at
2 because the other validators had already finished those rounds.
The ordinary cold test deliberately checks that no new vote was needed
on its schedule. Late delivery can fail that timing check.

A separate diagnostic combines closed donors from the ordinary outage
test with its earlier stopped copy. The donors may remember signatures
that this older copy lacks. **Never resume signing from this copy.**
The following dedicated image accepts the diagnostic `recover` command
and omits the proposal and vote signing paths. A normal node rejects
that command. Only the diagnostic image may run this mixed-age test.
Use the output of the ordinary outage scenario as `build/panel`.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_recovery_only --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/proof-only
make node-public-tiny
python3 -B verification/node/cold.py build/proof-only build/mixed --outage build/panel
```

The diagnostic checks convergence after 25 seconds and another 22-second
restart. It cannot restore missing local signing authority.

To check a genuine absence with signing disabled for both restarts,
use the same diagnostic image with fresh data directories. The signing
image participates only in the initial live interval.

```sh
python3 -B verification/node/cold.py build/proof-only build/absence-proof --proof-only --live build/ragnarox build/public-tiny
```

## Signed offline epoch boundary

After preparing the public fixture dependencies in [README.md](README.md),
run the offline check from the checkout root.

```sh
make network-transport
XLLC="$PWD/build/xllc" python3 -B verification/node/epoch.py
```

This test pins its own genesis inside the verification bridge. Ordinary
RXN1 startup must reject it. The public keys are the same six identities.
The previous, active and pending orders agree at genesis. Only staging
swaps records zero and one. The test generates a real pending ring
commitment, signs empty fallback blocks at slots 11 and 12, checks each
state root with an independent Python trie and reconstructs the epoch
marker from the parent entropy and the expected key order. Both native
optimization levels must import the signed blocks and reject a damaged
marker.

Gray Paper v0.8.1 `safrole.tex` defines next epoch membership using
pending keys in C(4). The slot-12 transition moves staging into pending
while the active identities retain their positions. The test demonstrates
why reading C(7) at genesis would make validators 0 and 3 UP 0 neighbours
one epoch early. Both genesis configurations start with the same
announcement policy. The reader maps both profiles' ports by Ed25519
identity, preserving roster order. It rejects duplicate or unknown keys,
nonempty fixture metadata, truncated contests and trailing bytes.

The bridge supplies finality indices to the real manager on the validated
branch. With only slot 11 finalized, slot 13 is too early to change policy.
With slot 12 finalized, the manager must still wait until slot 13 for
the one-slot grace period. A stale epoch-zero target must fail. This
checks the manager's announcement obligation offline. It does not
exercise finality voting, live stream reconciliation or peer discovery.

## Signed change of active order

Build a separate recovery verifier for slots 11, 12, 24 and 25. This
uses the pinned epoch genesis, SQLite and the same public fixture
dependencies as the offline test. The normal node keeps its slot limits.

```sh
make node-signers
export XLLC="$PWD/build/xllc"
for level in 0 3; do
  tools/native-xllc build verification/node/boundary.xlls -I rx-probe=verification/node -O$level -Dnode_public_tiny -Dnode_recovery_only -Dnode_epoch_grid -Dnode_boundary_probe --emit=obj -o build/boundary.o
  bash network/transport/build.sh boundary public-tiny
  cp build/boundary-probe "build/boundary-O$level"
done
python3 -B verification/node/boundary.py
```

Slot 24 activates the reordered keys. Its seal uses the new order while
audit duties still use slot 12's order. The verifier applies an outgoing
round-two proof, closes the archive and reopens at set one, round one.
It rejects changes to the child seal and body before accepting slot 25.
The test compares every retained parent roster and the selected state
root with independent replay, including after two more restarts.
Validator one moves to position zero for the child's audit duties.
Slot 24 stays finalized.

## Paired recovery across the change of order

Use the two verification binaries above. Choose fresh output directories
to keep the stopped SQLite archives and per-process traces for inspection.

```sh
for level in 0 3; do
  python3 -B verification/node/transfer.py "build/boundary-O$level" "build/transfer-$level" --level "$level"
done
```

Each process reopens its own archive under its original transport pin.
Only the donor has slot 25 initially and only the donor receives a ballot
schedule. The receiver learns the missing hash through CE 241, requests
a descending page through CE 128 and imports the signed child before
accepting the deferred vote. There is no UP 0 edge between these pins.

The nine cases cover an old set, wrong position, damaged signature,
phase zero, damaged child body, success, a duplicate after restart,
a valid replacement after phase zero and replacement after a held
request expires. The last case also delivers phase zero while the
expired hint still occupies the lane. The test checks the actual wire
bytes, session generations, tokens, tickets and stopped database rows.
Success selects slot 25 with one durable ballot and keeps slot 24 final.
This exercises recovery with fixed pins and pre-signed inputs. It does
not exercise live authoring, signing timers or transport rotation.

## Live public Tiny epoch change

Use the same prepared checkout as the offline test, including the public
Tiny signing archive. This separate image accepts only the epoch test
genesis. It starts at slot 11, accepts empty bodies through slot 12 and
never authorizes a later slot. The active electorate remains unchanged.
The fixture exercises a pending roster permutation within the same six
public identities. Run it within the second epoch. The manager refuses a
late bootstrap into a different epoch without its finalized snapshot.

```sh
set -e
for level in 0 3; do
  tools/native-xllc build node/main.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid --emit=obj -o build/node-public-tiny.o
  bash network/transport/build.sh node public-tiny
  cp build/ragnarox build/grid$level
  tools/native-xllc build node/main.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_epoch_pause --emit=obj -o build/node-public-tiny.o
  bash network/transport/build.sh node public-tiny
  cp build/ragnarox build/pause$level
  python3 -B verification/node/epochgrid.py build/grid$level build/eg$level --level $level
  python3 -B verification/node/epochgrid.py build/grid$level build/pg$level --level $level --paused build/pause$level
done
```

The six owners select and finalize through their normal signed votes.
The optional pause suppresses voting after selection of slot 12. All
six stop after grace, reopen on the standard epoch image and then vote.
Both runs stop and reopen once more after finality. Only the local clock,
process lifetimes and initial public configuration come from the harness.

The driver compares its replayed finality target with the durable head
before reading one snapshot. Both listener policies must validate before
either is installed. The manager requires slot-12 finality and at least
slot 13. Only the standard listener opens UP 0 streams. Eighteen directed
greetings cover the initial grid, and the changed grid adds eight. On
restart after finality all 26 are required under the restored policy.

Each session has a separate stderr trace of little-endian u64 pairs.
A first word of 0 or 1 identifies the policy epoch of an authenticated
greeting and the second gives the peer identity. Tags 3 and 4 count
prevote and precommit signer calls with the message length. A slot of
13 through 23 records activation and its durable revision. The offline
check compares the activation with the signed finality journal, matches
every local vote reservation to its exact target and rejects repeated
signing after finality. These records observe application events only.

## Delayed votes in the fixed Tiny profile

After replay or catch-up the single writer checks retained rounds before
requesting another signature. Each turn accepts at most one external
evidence token. A CE241 delivery can change one round. The two lists in
a CE243 proof share one authenticated round, including when admission
stops partway through. No transport event can interrupt the synchronous
reserve, record and release sequence.

Before signing, check a changed earlier round and the predecessor exposed
by ordinary advancement. A forward pass then visits up to two manifests
per turn in database key order. Each visit uses fresh heads. Stop on a
handoff, discard the previous cache and queues, then remap voting positions
by pinned key. Unknown keys disable signing. A stale or uncertain result
blocks signing. An advancing commit refreshes the selected and finalized
heads before another vote. The live profiles keep their original pins and
slot limits.

With N initial manifests, T successful nonterminal turns in a stable set
consume 2T distinct keys while at most N + T are available. Initial coverage
therefore takes at most N + 1 such service turns including the end check.
A terminal turn can also admit a local vote after coverage. The bound
depends on immutable retained keys, serialized delivery and successful
visits. Catch-up can raise the round ceiling while a pass is running.
The writer starts a follow-up pass on Extended. Repeated jumps can delay
signing indefinitely. Coverage gives no elapsed-time or finality guarantee.

CE241 accepts signed prevotes and precommits. A phase-zero primary proposal
is advisory and cannot trigger CE128 retrieval. Refusing it preserves an
occupied lane's metadata. Only the original immutable token in the same
peer session and electorate can reuse the hint. A replacement ballot,
invalid signature, known target, retry expiry, session reset or authority
handoff retires the old hint. A known target still requires ordinary
admission. Run the signed cache and scanner checks separately.

```sh
python3 -B verification/node/deferred.py
python3 -B verification/node/forward.py
python3 -B verification/node/timing.py
```

The driver samples monotonic time again after catch-up and handoff.
The timing bridge supplies a fixed round origin and stops at the public
signer callback. It checks the tick and direct reservation paths with a
stale sample and offsets of 0, 399 and 400 ms. Only the last sample can
reserve a prevote in these incomplete rounds.

### Controlled delivery order

Use the prepared public Tiny build from the epoch test above. The first
command makes a fresh diagnostic source copy. Only this copy holds
peer 4's round-two precommit on owner 5's evidence lane until its next
prevote. It also permits one extra slot at 14 after selection and finality
agree on 11. Slot 13 stays closed. The controller supplies no chain target
or signature. The temporary image records the heads, round, estimate and
GHOST at each acquired callback. The verifier matches callbacks to durable
reservations and checks finality on the child of 11.

```sh
set -e
python3 -B verification/node/delayed.py build/delayed-src
for level in 0 3; do
  tools/native-xllc build build/delayed-src/main.xlls -I rx-node=build/delayed-src -O$level -Dnode_public_tiny -Dnode_epoch_grid --emit=obj -o build/node-public-tiny.o
  bash network/transport/build.sh node public-tiny
  cp build/ragnarox build/delayed$level
  python3 -B verification/node/delayed.py build/delay-run$level --binary build/delayed$level --level $level
done
```

The returning owner stops at +65.5 seconds and reopens at +72.1 seconds.
Its round-three prevote can target 11 while best is sibling 12 and final
is 10. The prior estimate constrains the eligible branch. The delayed
commit publishes best and final 11. No callback occurs while they agree.
Once 14 is selected, the precommit follows the current GHOST, which can
still be 11 or can already be 14. These are controlled observations.
An earlier uninstrumented run retained both signatures on 11 without
recording the exact callback revisions.

### Earlier load observation

An unpublished alternative deferred external evidence while a recheck
was busy. Under two concurrent optimized builds the unoptimized run
ended at finalized slot 9 at +90 seconds. Five owners reached 10 during
shutdown. The comparison reached 11 at +75.184 seconds. Background work,
heads at the outage and vote targets differed. Eight round-ten deliveries
expired before one owner obtained slot 11. Later copies succeeded. None
expired during a busy recheck. With reduced load both variants delivered
the same 130 signed wires and finalized 11. These unmatched timings cannot
establish causality or predict the forward scanner's behavior under load.

## Continuous Tiny checkpoint through slot 25

Use the public Tiny signing and SQLite prerequisites from the live epoch
test. Build the opt-in grid separately for each optimization level. Use a
fresh directory for every panel. The controller creates the pinned genesis
and loopback layout. Only the six owners author blocks, select branches,
exchange evidence and call signers. No block, vote or decision is supplied
by the controller.

```sh
for level in 0 3; do
  tools/native-xllc build node/main.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_continuous --emit=obj -o build/node-public-tiny.o
  bash network/transport/build.sh node public-tiny
  cp build/ragnarox build/continuous$level
  python3 -Bu verification/node/continuous.py build/continuous$level build/first-change$level --level $level
done
```

The six processes start during slot 11. The ordinary grid retains its
slot-12 cap. The continuous image accepts empty bodies through slot 25.
A boundary changes listener policy only after the one-slot grace period
and finality within that epoch. Both listeners derive their views from
the same finalized header, hash and posterior. A cold start in epoch two
can rebuild directly from the finalized child. Listener policy and the
voting electorate have different activation rules.

The pending order changes at slot 12. The slot-24 state exchanges the
first two active positions without replacing members. The original
electorate finalizes 24. Each signer keeps its genesis identity and signs
slot 25 in its new voting position. The stopped verifier follows the
verified C(8) chapters and checks both signed phases for every target.
It expects 15 consecutive descendants and 180 distinct signed votes.
The controller allows delivery until second 186, saves the stopped
stores and traces, then restarts all six for eight seconds. Reopening
must reproduce all rows, activate epoch two and issue no signing calls.

The observer can read `epoch` (Unix seconds), `processes.json` (six PIDs
or null in original identity order) and the final `finished` marker.
The marker indicates shutdown, not a successful audit. Trace tags zero
through two identify the policy epoch of a greeting. Tags three and four
are signer callbacks. A tag of at least 13 records the activation slot
with the durable revision.

### Delivery limits

A diagnostic run found a peer still waiting for the fifth precommit on
24. Two signers changed sets with the prevote still in flight to that
peer. Their released precommits had never been offered on that link.
The continuous image keeps one separate copy of the previous set's
released ballots, cursors and pending ballot tickets. It never uses an
old proof ticket as a ballot receipt. Only the same authenticated
connection may finish that queue. New and previous ballots alternate
opportunities on an idle lane. A pending attempt keeps its ticket until
retirement. Each item still has a three-attempt limit. A receipt proves
delivery, not remote finalization.

A restart or connection change needs independent historical recovery.
The volatile queue cannot repair an offline peer on its own. This is
the local Tiny evidence profile. The 65-entry history includes genesis.
Snapshots request up to 24 ancestors for transition validation. The
continuous outbox holds 64 ballots per set, checked before signing.
The original images retain 32. These bounds cover this checkpoint only.
The wall-clock run is separate from ordinary PR checks.

### One interrupted owner at the first change

Use the continuous O3 image above and the [pinned MCP environment](../verification/mcp/MILESTONE.md).
Run from the repository root with a fresh output name and an uncontended
machine. The observer must cover both sessions. If launch fails before the
process list exists, stop the observer separately.

```sh
base=build/outage3
log=$base.jsonl
sdk=build/mcp-env/bin/python
observer=verification/mcp/milestone.py
"$sdk" -B "$observer" watch build/continuous3 "$base" "$log" &
watcher=$!
python3 -Bu verification/node/outage.py launch build/continuous3 "$base"
wait "$watcher"
python3 -Bu verification/node/outage.py verify "$base" "$log" --level 3
"$sdk" -B "$observer" audit "$base" "$log" --rotating > "$base.audit"
```

All times use the same epoch. Stop pin five at second 143, return it at
166 and stop all six at 186. The interrupted store must have finalized
slot 23 in set zero and entered round 14 without importing 24. Five
uninterrupted owners must independently publish the changed policy and
complete an MCP round at finality 25 entirely inside the outage. All six
must complete another such round before the cutoff. The reported delays
measure observation from the return request. Reopening for eight seconds
must preserve every row without repeating a signing callback. The separate
SDK audit checks the observed ancestry against the stopped archives.

On a new authenticated connection the continuous voter reconstructs
one predecessor from the replayed transition. It can resend its own
completed CE 241 ballots for the change and the new opening. It may
also supply a verified two-phase CE 243 proof to a strictly earlier
round. The same-round receiver requires individual ballots. Each pin
uses its position in the corresponding roster. The sender makes up to
three passes per connection, waiting 1.5 seconds between passes. Only
the matching ticket can confirm a delivery. A FIN cannot establish
policy activation or finality. No historical signing authority is
restored.

An interruption at finality 22 in round 13 is a separate case. In the
matched O0 run the returning owner reached finality 24 by second 186.
It had all six opening prevotes and only its own precommit. It reached
25 only during the full restart. That run fails the live check. Preserve
its stopped inputs separately. Neither the bounded retries nor the
one-change history guarantee recovery under arbitrary delay.

### Offline delivery controls

The following opt-in probe takes the retained outage directory for
either cursor. It uses disposable copies of the public test archives.
The five cold donors must export the archived ballot bytes and a matching
proof without signing. The receiver runs ordinary local voting without
sockets. The probe simulates two failed attempts per remote precommit
and keeps the third ticket pending across a decision turn. A copy with
the third attempt refused must exhaust its passes. The original tickets
then deliver the withheld ballots without restarting the voter. The
simulated receipts cannot establish whether the live O0 cutoff caught
pending or exhausted attempts. Run the same command with the retained
round-13 directory in place of `build/outage3` for the earlier case.

```sh
for level in 0 3; do
  tools/native-xllc build verification/node/rejoin.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_continuous --emit=obj -o build/boundary.o
  bash network/transport/build.sh boundary public-tiny
  python3 -B verification/node/rejoin.py build/boundary-probe build/outage3
done
```

## Repeated Tiny epochs through slot 37

Use the same prerequisites and the SDK environment described in
[the MCP milestone guide](../verification/mcp/MILESTONE.md). Run each
level separately on an idle host. Start the watcher before the owners.
Use a fresh short path each time and stop the watcher manually if
setup fails before the controller creates its shutdown marker.

```sh
python3 -B verification/node/test_repeated.py
level=3 # Repeat with 0.
tools/native-xllc build node/main.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_continuous -Dnode_continuous_long --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
base="$PWD/build/repeat$level"
sdk=build/mcp-env/bin/python
observer=verification/mcp/milestone.py
"$sdk" -B "$observer" watch "$base/ragnarox" "$base" "$base.jsonl" &
watcher=$!
python3 -Bu verification/node/repeated.py build/ragnarox "$base" --level "$level"
wait "$watcher"
"$sdk" -B "$observer" audit "$base" "$base.jsonl" --rotating --minimum 26
```

Slot 35 is the 25th block after genesis. The next two imports and the
cold reopen exercise the sliding 24-ancestor window. Slot 36 keeps
the active order. Both listeners must switch to epoch three
after durable finality at 36 and no earlier than slot 37. On restart only
the reordered grid remains, with three neighbors per owner. The controller stops at second 258 and
reopens all six stores for eight seconds.

The stopped check expects 27 consecutive blocks and the same journal
targets on all six owners. Set zero covers rounds 1 through 14 from
genesis. Set one starts from the slot-24 anchor and finalizes 25 in
round one. Subsequent decisions may finalize multiple ancestors. A
decision at 36 must precede the final decision at 37. Every round must
have two completed local signatures on every owner. Each owner must
retain at least five distinct supporting voters per phase and a compact
proof with five or more supporting precommits. A vote supports its
target and its ancestors. Each local precommit also needs a prevote
quorum on that branch. These checks reconstruct signed support after
shutdown. They cannot reconstruct packet order at signing time.

Add `--one-per-slot` to the controller for the stricter timing diagnostic.
It requires every local phase and every decision to target its own slot,
set-one rounds 1 through 13, 324 distinct votes and activation at 37.
To repeat the diagnostic
on an existing stopped panel without relaunching the owners, run

```sh
PYTHONPATH=verification/node python3 -B -c 'from repeated import verify, Path; import sys; verify(Path(sys.argv[1]), sys.argv[2], True)' "$base" "$level"
```

The live count starts **after** the first common finalized MCP anchor.
An anchor at 11 and common tip at 37 yield 26 descendants. Check gaps
between complete reads separately from availability of heads. A heads
reply can succeed even if its pinned ancestry page is stale.

The longer image emits little-endian pairs of 64-bit words to stderr.
Greeting tags are 100 plus the policy epoch, followed by the original
peer identity. Signing and activation pairs retain their earlier format.
Tag 200 starts a 96-byte record containing the tag, monotonic milliseconds,
local catalog revision and original owner index followed by the 32-byte
best and finalized hashes. This samples the first local head read at a
changed revision. Reads can skip revisions. Times describe observations
inside the owner and cannot establish packet arrival or commit time.

## Reusing 64 release slots through slot 61

Add `-Dnode_release_window` to the repeated image above. Use a new
runtime directory, append `--stop 61` to the controller and use
`--rotating --minimum 50` for the SDK audit. The controller stops at
second 402 and reopens in epoch five. It checks all five activations
against the durable boundary and requires all six owners to reach
release 65 in set one **before** restart. Tags 201 and 202 record the
round after successful local prevote and precommit admission. The
stopped audit matches these to consecutive rounds, signer callbacks
and retained signed records. A run with fewer releases can demonstrate
finality without exercising the capacity limit.

Run the offline controls before the timed panel.

```sh
for level in 0 3; do
  tools/native-xllc test tests/node/window.xlls -O$level -Dnode_continuous -Dnode_release_window
  tools/native-xllc test tests/node/rotation.xlls -O$level -Dnode_continuous -Dnode_release_window
done
python3 -B verification/node/response.py
python3 -B verification/node/pressure.py
python3 -B verification/node/sparse.py
python3 -B verification/node/test_repeated.py
```

A full queue first reclaims the common retired prefix across the five
remote transport pins. Otherwise the owner verifies the oldest resident
wire against storage and checks all affected lanes before shifting.
A same-set catch-up can skip a precommit and entire rounds. Each lane
keeps the first and last live demotion addresses and a count of the
actual outstanding demotions. Live addresses must increase. A new
round begins with a prevote. Compaction preserves the original ticket,
generation, retry delay, attempt count and proof buffer.

The offline sparse fixture withholds all receipts for 68 prevotes in
odd rounds. Five other authorities sign intervening even-round proofs.
After four demotions it compares the ordered deliveries with the local
reservations and retained ballots, including releases 65 and 66. It
also checks a replaced connection, a negative receipt and a cold reopen.

Three failed attempts leave the oldest set-one ballot outstanding.
Counting exhaustion as delivery would allow compaction to discard it.
Keeping that ballot alone at the front can also prevent progress if
its target is on a fork unknown to the receiver. The rotating sender
allows one queued proof, one later resident and one later historical
address between head retries. A proof gets at most three attempts.
The next head retry is due after one second and these bounded turns.
The historical sweep fixes its end until wrap. The resident sweep
wraps at the end of the fixed buffer. A volatile 64-bit mask per pin
suppresses confirmed resident secondary offers. A matching ticket must succeed on the issuing connection.
Bits shift with resident bytes. A demoted pending item loses its bit
position and cannot mark the replacement slot. Connection replacement,
handoff and restart clear the mask. No bit implies remote finality.
Historical offers may repeat. Secondary offers have their own
transport ticket and never advance the ordered
cursor. Only acceptance of the head on the issuing connection does
that. Shutdown does not wait for outstanding work. Set zero retains
the original handoff path. This image rejects a second set change.

The handoff repair serves the outgoing change and opening replacement
phases. A later complete proof can advance a lagging peer safely.
Neither reconstructs every intermediate same-set ballot. Restart loses
resident ballots even before the first overflow. From set-one round 2,
a cold process visits both phases of the previous round first, then
rounds 1 through R−2 in ascending order for current round R. Each
cold address appears once in the ordered scan. Later live demotions
append after it. The current round is restored independently. Failure,
a secondary sweep or loss of volatile receipts can cause another offer.
The sender checks at most
one historical address per connected peer per sender turn, plus at
most one oldest resident for a full-queue signing preflight. There is
no index proportional to the round number. Large jumps can take many
turns to drain. The startup journal audit remains a separate full replay.

Each replay reads the authenticated session and both L manifest ranges,
including both ranks for each of the six positions. It resolves the
original key in the current roster, rejects conflicting local ranks,
and checks the target header and posterior against the chain. The G
reservation must bind that signer, genesis, authority, set, round,
phase and message digest. Its completed signature must verify and equal
the L signature byte for byte. Historical reads never reserve or sign.

Cold and sparse live scans may step over an address only with no local
L entry for that phase, consistent manifest counts and no corresponding
G row. A local precommit requires its prevote. A gap consumes one turn
without issuing a ticket or reducing the outstanding count. Neither
live endpoint nor a retry can be skipped. Each secondary traversal
uses its own frozen tail and count. The serialized owner assumes intact,
committed SQLite transactions. A missing row still named by a manifest,
an orphan L wire, L without G, pending G or completed G without L stops
replay. A crash before local admission cannot create publication rights.
Coordinated erasure of all evidence of a past phase cannot be
distinguished from a genuine gap by these records alone.

Before closing the transport each owner writes five final pairs, one
per remote pin in order. Tags 210 through 215 identify the pin. The
low byte counts remaining resident ballots. Bits 8, 9 and 10 indicate
a historical range, an outstanding ticket and an active proof. Bits
11 and 12 count attempts on the selected item. This snapshot covers the
active sender only. A historical range may include unprobed cold gaps.

### Experimental checkpoints

These observations belong to the named builds only. The live checks
require both common finality and the specified release coverage.

The earlier local experiment
`dd697ad401281fd3cba9ed1cfbeb13ca89097610` retried only the oldest
ballot after three failures. O3 reached slot 61 with 50 descendants.
O0 stopped at 45 on one owner and 50 on the other five. No owner
reached release 65 at O0. This blocked retry strategy is excluded
from the rotating sender.

The rotating experiment `dd14181fea00df475a9f6b39c6f21802a14416aa`
reached common slot 61 at O3. Three siblings remained off the selected
path, leaving 47 descendants after slot 11. Owner 1 admitted 60 ballots
and the other five admitted 70 each. The checkpoint failed, so O0
was withheld. The six stopped stores reopened unchanged. Matching
retained votes alone cannot identify the delivery route or count
attempts.

With the receipt mask at `41a8de41c49bf37ee6ee7c6d3c3fcb12c646a208`,
O3 passed the slot 61 checkpoint with 50 descendants, 612 distinct
votes and 74 admissions per owner. The six stores were unchanged
on restart. O0 failed both agreement and restart checks. Owner 5
finalized 49, the parent of 51 on the other five owners. Admissions
ranged from 21 to 34. After restart owner 0 added block 55 and
owner 1 added blocks 55 and 61. All votes, signed reservations and
proofs were unchanged. Neither run logged which mask bits were used.
The difference between runs cannot establish the mask's live effect.

### Stopped sibling and receipt controls

Use the preserved O3 `fairrun3` archive for the two specific signed
forks. A different timed run need not produce either sibling. The
offline harness copies each stopped writer to a fresh directory under
`build/` and checks all rows after each replay. It uses no sockets.

```sh
for level in 0 3; do
  tools/native-xllc test tests/node/mask.xlls -O$level -Dnode_continuous -Dnode_release_window
  tools/native-xllc test tests/node/receipts.xlls -O$level -Dnode_continuous -Dnode_release_window
  tools/native-xllc build verification/node/siblings.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_continuous -Dnode_continuous_long -Dnode_release_window --emit=obj -o build/boundary.o
  bash network/transport/build.sh boundary public-tiny
  python3 -B verification/node/siblings.py build/boundary-probe build/live664/fairrun3
done
```

The native verifier restores the signed archives, then varies only the
in-memory selection and finality descriptors. It tests sibling 43 of
42 and sibling 60 of 61. With no audit views supplied, the donor can
serve the selected child but cannot establish that its off-path sibling
is viable. The receiver can
stage a page before finality moves. Both a new page and a previously
staged page fail after the other child is final. A known signed ballot
remains admissible on the original donor. These controls do not
establish which pages were actually requested during the run.

The receipt fixture supplies synthetic results for 25 later releases
behind one unresolved ballot. The reference counter recognizes a
matching ticket accepted on the issuing connection. The second sweep skips all 25
confirmed items on a stable connection.
A negative result followed by a connection change leaves three items
to offer again, including one earlier success on the old connection.
The primary attempts remain independent. These are deterministic
scheduler counts. The stopped stores cannot measure actual send counts.

### Checking insufficient precommit support

Run `python3 -B verification/node/support.py` to compare ordinary replay
with the release-window voter at O0 and O3. The extended path only
defers an unsupported precommit after four communication bounds.
Each eligible tick reads the current heads, authenticated authority,
round and evidence again. It requires a unique completed local prevote
matching the stored response and no current prevote GHOST.

A voter adds at most one unit to any target. Counting both ranks of
an equivocation and all unresolved targets overestimates support.
Even importing every unresolved target cannot turn fewer than five
authenticated wires into five supporting voters. New ballots can, so
the owner never caches a refusal. A possible quorum, uncertain read
or incomplete local binding goes through full replay. The ordinary
refresh still propagates errors. This check grants no signing rights
and leaves delivery, pending work, capacity checks and the signer
gate on their existing paths.

The repeated signed panel at
`72f517dc50303f1b7aed6be1cedd4988a59e9853` included both the
previous-round restore order and the support check. O3 finalized 61
with 50 descendants after 11, 612 distinct votes and 74 admissions
per owner. O0 reached best 61 on all six owners but finalized 48
with 35 descendants. Slots 43 and 46 were siblings outside the
finalized path. Admissions were 45, 48, 48, 47, 48 and 48.
Neither the required descendant count nor the release threshold was
met at O0. All six stores at each level reopened unchanged without
signing. These results do not isolate the effect of either change.

In the stopped O0 records, owner 0 lacked block 49 and the five
round 23 prevotes targeting it. Owner 3 lacked block 51 and one
round 24 prevote. All stores contained four round 24 precommits
for 50. No selected donor path at shutdown contained 49 or 51.
On separate copies, importing the signed block 51 and admitting the
original prevote made owner 3 eligible to precommit 50. This offline
check stopped before signing. The records cannot establish when a
particular sibling or vote was requested during the run.

## Offline phase-three decisions

Run `python3 -B verification/node/phase3.py` after setup. The signed
Tiny fixtures use a stopped signer and disconnected transport at O0
and O3. The test counts journal entries and predecessor checks by
catalog revision, compares both outbound packet slots and checks
durable rows across builds and cold recovery.

The phase-three owner runs serially. Accepted entries, authority
backing and scratch must stay stable throughout the decision. No
callback or other writer may mutate the owner or its store. The guard
rejects recursive ticks during the decision after ordinary sending.

A local draft can only reach the outbox after decision verification,
a durable write and a successful refresh. A refused split cursor
write leaves the round open. An advancing write failure or a failed
postcommit refresh stops the driver. If both journal replay and
outbound encoding fail, replay refusal takes precedence and the
round stays open. Encoding failure alone stops the driver. A retry
at the same revision skips replay. A new revision requires fresh
verification, including after an earlier read failure.

Cold recovery verifies the journal before rebuilding a catch-up packet.
A compact commit can finalize a parent while a child still has enough
possible support to keep the round open. Later ballots can also give
that child a quorum in both phases. In either case the owner keeps
the stored decision and cursor and leaves the advertisement empty.
The reconstructed candidate must be the stored target or its descendant.
Only a complete round for the exact target can publish a packet.
Invalid evidence, missing support, unsafe rounds and encoding failures
still stop recovery. A stored catch-up must pass its original checks.
