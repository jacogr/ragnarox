<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Public Tiny audit journal

The first online fixture has six validators, two cores, a single report
released on core 1 in slot 3 and only initial draws. Both cores are drawn
and only the released report remains. This bounds the journal to six
announcements and twelve judgments, allowing one of each sign per
validator. Wider profiles require different bounds. A relayed judgment
can precede its author's announcement. A local judgment requires the
local announcement and a checked execution result.

## Stored records

Integers are little endian. H is BLAKE2b-256. Every value ends with H
of all preceding bytes. The parent catalog revision advances on each
write transaction. The JAM time field counts whole seconds since the
test epoch. It may repeat. The log orders statements by revision.

| Key | Payload before checksum |
| --- | --- |
| NAE1, release hash, ordinal u16 | RXE1, full key, revision u64, JAM seconds u64, authenticated peer Ed25519 key, kind u8, body size u32, body |
| NAC1, release hash | RXC1, full key, count u16, latest event revision u64, H of the complete latest NAE1 value |
| NAS1, local Ed25519 key, kind u8, scope | RXR1, full key, H of the GP signing message, optional completed body |

Tags are four ASCII bytes. Each key or digest field is 32 bytes. Ordinals
start at zero. Recovery checks all 18 positions, including any holes or
orphan entries beyond the tail. It authenticates every retained statement
against the release history before reconstructing selection and finality.
A peer identifies the delivering connection. The signed statement identifies
the original author. Repeats from another relay consume no position.

Kind 240 is the 202-byte local RXAA1 initial announcement scoped to the
release block. Kind 145 is one unframed CE 145 judgment scoped to the
report digest. Epoch (u32), position (u16) and the negative guarantee
suffix are specific to each history. Only the GP signature can be reused
across branches. Verify it against the current signing identity and sign,
then rebuild and check the new envelope with the current exact support.

The writer reserves a signing attempt before calling the signer. An
interrupted reservation stays pending across restart. The signed response
and its first evidence entry commit together before any transmission.
A completed block-specific announcement needs its matching local entry.
A completed judgment needs a matching entry on at least one retained
release of the report. An inconsistent archive fails reopening. These
checks assume a current local signing ledger. Never use an older copy to
resume signing after later activity.

Only the local publication path can introduce a statement signed by the
local key. A local judgment requires an earlier committed local duty on
this block, even when reusing a signature. A distinct remote signer’s
judgment may arrive before its announcement. Run
`python3 verification/node/statements.py` to exercise these rules with
authenticated Tiny packets and a resident journal at both optimization levels.

## Six independent owners

The explicit public Tiny tag `RXJ1` uses the two signed bodies from
`RXP1`. It enables CE 147, local RXAA1 and standard CE 145. The earlier
`RXA1` remains a direct retrieval control. Each profile is bound to the
archive. Only the two credential owners receive the optional work file.
These cases use pre-signed availability assurances. They do not claim
custody, shard recovery, later tranche coverage or network interoperability
beyond the local test profile.

Use the [public configuration](README.md) and a fresh short directory per
case. Run sequentially because the external reference builds share files.
The node has no runtime dependency on the reference generator or scripts.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_audit_trace --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/online
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_audit_trace -Dnode_duty_pause --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/paused
python3 -B verification/node/online.py build/online build/public-tiny build/absent611 --case absent
python3 -B verification/node/online.py build/online build/public-tiny build/pending611 --case pending --paused build/paused
python3 -B verification/node/online.py build/online build/public-tiny build/missing611 --case missing
python3 -B verification/node/online.py build/online build/public-tiny build/mismatch611 --case mismatch
```

The controller prepares public inputs and controls process lifetimes.
Each owner executes the signed branch, verifies the historical service
view and computes its own observations, selection and finality. Local
announcements and judgments retry on reconnect. A matching receipt
stops delivery on the current connection only. A receipt carries no vote.

| Case | Validator 5 | Required result |
| --- | --- | --- |
| absent | Stops at +16 seconds before slot 3. Reopens at +40. | Five finalize before the returning import. Six converge on 12 statements. |
| pending | Stops at +32 after reserving a duty without completing it. Reopens unpaused at +40. | Five announce and judge. All six finalize. Every row on 5 remains unchanged. |
| missing | Neither guarantor has the work. | Six announcements, no judgments. Best and final remain 2. |
| mismatch | Both files have an altered final byte. | Same pending outcome. A direct mismatch cannot justify a negative vote. |

All owners stop by the end of the observation interval at +68 seconds.
`stopped/` preserves the first closed directory of validator 5. The
diagnostic build appends 152-byte samples to each `INDEX.err` after
release import. Fields are monotonic milliseconds, revision and statement
count as u64, followed by best hash, finalized hash, release hash and
posterior root. The trace observes changes and does not participate in
selection. `report.json` compares the signed branch, posterior roots and
finality with the independent reference. Offline evidence verification
can then use each closed SQLite directory separately.

## Live Tiny availability

The opt-in public Tiny profile `RXD1` supplies the slot-two guarantee
and a zero-length assurance field. This fixed three-slot test uses one
assignment on core one, the initial six validators, no epoch change and
a package without exports. Each signed block extends the previous slot.
Only the two original guarantors receive the work bundle.

The active five owners obtain their own CE 137 columns over loopback.
Each verifies the proof, commits the custody record and reopens it before
requesting a CE 141 signature. The release author needs five verified
assurances in canonical order. An owner that missed the traffic checks the
signed release through the ordinary import path. Importing the batch does
not add entries to that owner's direct inbox.

| Key | Sealed payload before the 32-byte checksum |
| --- | --- |
| `NCS1` + signer + 141 + parent | Existing signing reservation bound to the exact assurance message. Completion includes the checked 97-byte body. |
| `NCI1` + parent + position (u16) | `RXI1` + key + insertion revision (u64) + authenticated peer + exact 97-byte body |
| `NCM1` + parent | `RXM1` + key + remote position mask (u8) + greatest insertion revision (u64) |

The parent is the full slot-two header hash. A repeated direct statement
keeps its first revision. Each new position and the updated mask commit
together. Reopen checks every position against the prior roster, rejects
holes or orphan receipts and verifies completed local signatures against
retained custody. Each local signature in the release must match a
completed response even if a different validator authored the block.
Only a timestamped custody profile may reopen a nonzero
sealed custody clock. The supplied epoch must still match the archive.

Build the diagnostic `build/online` image as above and use a new directory.

```sh
python3 -B verification/node/availability.py build/online build/public-tiny build/availability611
```

Validator 5 stops at +10 seconds and returns at +40. The other five
must have finalized the exact reference release before its import on 5.
The test checks twenty direct receipts, five local completions, six
reopens from closed copies, and rejection of ten damaged inboxes and
fifteen missing, pending or mismatched signing records in addition to
the audit journal checks. Only the custody clock may advance
during the isolated reopen. For an unoptimized run build at `-O0` and
pass `--level 0` to the verifier.

For the pre-release control, build a second public image with
`-Dnode_assurance_pause` and add `--paused PATH_TO_SECOND_IMAGE` to
the command with a fresh directory. Only owner 1 uses the second image.
It acquires the signing right without invoking the signer, stops at +22
and reopens with the normal public image. Owner 5 stays offline. The
reservation must remain pending and the release must remain absent.

## Recovery from three distinct assurers

On the public Tiny `RXD1` profile, validator 5 uses CE 138 exclusively.
The driver rejects a supplied bundle for this owner at startup, skips
direct requests and rejects inbound CE 147 traffic on that profile.
The panel tests the startup refusal on a separate closed copy. The file
exists in the shared test directory. This is a check of the node's input
and protocol paths, with no operating system isolation claim. The other
five continue to fetch work over CE 147. Each responder must
have attested to the released core in the signed child and must still hold
the assigned column. The receiver checks the peer, original request,
coordinate and proof before keeping a private copy. A second delivery of
the same coordinate cannot advance recovery. Three distinct authenticated
shards allow reconstruction and historical evaluation. A local positive
judgment still requires successful execution and the recorded duty.
Selection and finality require their own later votes.

Use a new short directory. The diagnostic flags are for this test alone.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_audit_trace -Dnode_shard_trace --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/shards
python3 -B verification/node/shardpanel.py build/shards build/public-tiny build/shard611
```

For the unoptimized run use `-O0` and `--level 0`. The process schedule
uses the configured test epoch. The controller supplies no messages,
shards, audit verdicts or voting decisions.

| Seconds | Process change |
| --- | --- |
| +10 | Stop 5 before the guarantee and save its closed archive. |
| +29 | Stop 0, 3 and 4. Start 5 alongside 1 and 2. |
| +44 | Stop 5 after two receipts, copy the closed partial state and reopen it. |
| +50 | Start 4. Validator 5 can now reconstruct using 1, 2 and 4. |
| +59 | Start the two original guarantors, 0 and 3. |
| +80 | Stop all six and compare every signed history and commitment. |

The opt-in trace tests a changed proof and an immediate duplicate per
accepted shard. Validator 5 captures two successful receipts before its
second stop and three after reopening. The maximum accepted justification
is 427 bytes. Each receipt in `receipts.json` contains the process session,
monotonic milliseconds, revision, source Ed25519 key, distinct count,
coordinate, request, chunk and justification. The last three fields are
hex application bodies with the original frame boundaries preserved.
This diagnostic records the identity reported by the authenticated
session. It does not independently capture QUIC traffic.

The verifier saves the diagnostic stream in `5.raw` and retains ordinary
head samples in `5.err`. A 152-byte diagnostic has little-endian u64
milliseconds, revision and tag, three 32-byte fields for source, erasure
root and lookup hash, then u64 distinct count, coordinate, evaluation
result and local event ordinal. Tag 138 adds the 34-byte request, 90-byte
chunk, u64 proof length and exact proof. Tags 139 and 145 mark evaluation
and durable local publication. `shards.json` contains those decoded
records. `lifecycle.json` brackets each start and readiness in the same
clock domain. `SHA256SUMS` covers the comparison bundle, input layout,
epoch, samples, report, receipts and the three closed owner-5 databases.

## Restart after a finalized local judgment

The Gray Paper v0.8.1 auditing and judging rules require a validator to
announce its duty, reconstruct and evaluate the work, and issue a signed
judgment. The duty concerns the report on its release block. Reopening a
database does not introduce another release. See `auditing.tex` in the
pinned Gray Paper, especially the initial audit, data fetching, judgments
and finality rules.

The fixed RXD1 profile binds one release at chain index three. On restart
the node revalidates the signed history, custody and assurance records,
the original duty and vote, both signing reservations, and the finality
journal. Only after these checks may a finalized release with its own
verified local vote skip another shard request and evaluation. A remote
quorum, a pending right or a signature from a different branch cannot
substitute for that vote. This decision leaves peer service, retransmission
and incomplete duties active.

Run the following on a **closed** shard panel using fresh loopback ports.
The diagnostic image uses separate flags from the capture image.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_restart_trace --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/restart-probe
python3 -B verification/node/restart_shards.py build/restart-probe build/shard611 --level 3
```

For the baseline comparison, use the same diagnostic code with the
pre-change driver and replay policy from #640. This keeps both images
on the same instrumentation without adding a runtime switch.

```sh
mkdir -p build/restart-baseline
cp node/*.xlls build/restart-baseline/
git show d2b1377:node/driver.xlls > build/restart-baseline/driver.xlls
git show d2b1377:node/localchain.xlls > build/restart-baseline/localchain.xlls
tools/native-xllc build build/restart-baseline/main.xlls -I rx-node=build/restart-baseline -O3 -Dnode_public_tiny -Dnode_restart_trace --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
python3 -B verification/node/restart_shards.py build/ragnarox build/shard611 --level 3 --baseline
```

Repeat with `-O0` and `--level 0`. The probe counts successful CE 138
request enqueues (`Q`), peer replies (`S`), historical evaluations (`E`)
and announcement and judgment signing callbacks (`A`, `J`). Counts refer
to the four-second test window. No packets or keys are logged. This
diagnostic uses stderr exclusively, separately from the head and shard
traces. The test compares signed history and preserved records, checks a
completed restart, repeats interrupted recovery with two then three
holders on fresh copies, and rejects eight damaged local records.

For the independent finality control, build another probe with
`-Dnode_duty_pause` as well as `-Dnode_restart_trace` and add
`--paused PATH_TO_PAUSED_PROBE` to the restart command. The five other
validators already have the signed release. Owner 5 catches up from its
slot-one copy, then finalizes with a pending announcement. On the next
normal restart, peer finality still cannot replace the local judgment.
The test records each process session separately, requires evaluation
on both launches and checks every pending-owner row remains unchanged.
