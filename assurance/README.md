<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Availability assurance

[Column admission](column.xlls) follows [Gray Paper v0.8.1, Availability
Assurance](../vendor/graypaper/text/assurance.tex). Use `rx-assurance`
with the repository wrapper. This component takes explicit data and
keeps no keys or global state.

## Verifying delivery

1. Call `@column.target` with an accepted assignment, its core and the
   active validator sequence used for distribution. Supply the intended
   validator index and registered Ed25519 public key. Provide disjoint
   temporary storage for the canonical report. Discard scratch on return.
   The target embeds the full report digest and borrows the availability
   specifier and validator sequence. Use `@column.same` on constructed
   targets to check the assignment slot, report, profile, index and
   complete ordered Ed25519 set.
2. Call `@column.start` on fresh storage for the target's row count.
   Each export occupies a row. One proof page follows per group of up to
   64 exports. Empty exports need no rows.
3. Pass the validator's audit chunk to `@column.audit` and each segment
   or page to `@column.row`. Use the original zero-based row indices.
   Proofs can arrive in any order. Invalid deliveries leave the slot
   unchanged. A valid duplicate preserves the first admitted view.
4. `@column.complete` rechecks every retained proof for this validator
   under the report's erasure root. One column cannot establish whether
   the complete work report will pass evaluation.

The caller owns storage. Keep every accepted descriptor, byte slice and
proof path live, immutable and disjoint from scratch. In particular,
copy data out of reusable distribution buffers before admission. Only
the first accepted view for each slot must remain pinned. Use separate
column storage for replacement assignments. A complete delivery alone
does not authorize an assurance for another head.

Run `tools/native-xllc test tests/assurance/column.xlls -O0` and repeat
at `-O3` for Tiny and Full with empty exports and with a proof page.
