<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Accepted fork history

Use `<rx-chain:history>` after a successful signed state transition and
posterior root calculation. The caller serializes access and retains all
borrowed bytes unchanged, together with the caller-owned entry array.

Initialize with `@chain.start` using the agreed genesis header and state
root from [Header](../vendor/graypaper/text/header.tex). Genesis occupies
entry zero and starts finalized and audited. No verified slot sealer
exists for genesis, so it contributes zero tickets.

Pass `@chain.accept` the exact signed header, computed posterior state
root, schedule entry verified by Safrole and concatenated 32-byte hashes
of reports actually accumulated in this transition. Omit reports merely
made available or queued. Empty bytes mean known empty accumulation.
The sealer is the 32-byte fallback key or the 33-byte winning ticket.
The history retains its class. Only accepted transitions may enter this
interface. Network input must first pass block and state verification.

Parent links require both the signed parent digest and its posterior
state commitment. Insert parents first, even for an alternative fork.
A retry with the same signed header and transition facts returns the
existing index. A contradictory root or other inconsistent metadata
fails without replacing it. The caller must resolve missing ancestry,
conflicting transition results and capacity failures before relying on
a complete view. Retry with additional storage by copying the populated
prefix in order and replacing the entries slice.

[Best Chain](../vendor/graypaper/text/best_chain.tex) counts the inclusive
ancestor set defined in Header. Every ticketed child increments its
parent's score. Skipped slots and fallback seals contribute zero. Distinct
accepted headers in one slot flag both entries even when the authors or
parents differ. Keep this evidence when the selected head changes.

Run `tools/native-xllc test tests/chain/history.xlls -O0` and repeat at
`-O3` for ancestry, duplicates, competing headers and capacity handling.
