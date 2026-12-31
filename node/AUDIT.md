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
