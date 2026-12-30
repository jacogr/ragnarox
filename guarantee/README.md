<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline guaranteeing

[Guaranteeing](../vendor/graypaper/text/guaranteeing.tex) permits using the
most recent chain state. This producer takes an authenticated snapshot and
checks inclusion against that head. It makes no prediction about vacancies,
offenders, entropy or validator counts in a future block.

Use `@guarantee.assigned` from `<rx-guarantee:assignment>`. Supply the head
header hash, profile, [Reports epoch and context](../stf/REPORTS.md), and
ordered offender keys. For vacancies use the head's current C(10).
Pin the expected head hash and slot in the duty alongside the proposed
guarantee slot, core and local validator index. Refresh the snapshot and
repeat all checks when the selected head changes, even within a slot.

The result borrows public key bytes from the selected rotation in validator
order. It preserves validator indices and excludes filtered and null keys.
The current active population determines the shard count even when the
previous rotation supplies the signers. A retired or occupied core, an
ineligible local signer or fewer than two eligible validators yields no
team. The two-signer preflight is a local inclusion policy. The suggested
average of two signed reports per slot is a separate operator policy.
