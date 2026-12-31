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
