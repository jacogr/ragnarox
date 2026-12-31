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

Use current targets for all new receipts. To service a prior RXC1 duty
use [explicit historical recovery](../storage/README.md#archival-availability).
These old views remain separate from admission and assurance even on
cores where the numeric shard index stayed the same.

1. Call `@column.target` with an accepted assignment, its core and the
   active validator sequence used for distribution. Supply the intended
   validator index and registered Ed25519 public key. Provide disjoint
   temporary storage for the canonical report. Discard scratch on return.
   The target embeds the full report digest and borrows the availability
   specifier and validator sequence. Use `@column.same` on constructed
   targets to check the assignment slot, report, profile, index and
   complete ordered Ed25519 set, including the archive version.
   Use `@column.index(target)` to derive the
   [assigned shard](../work/AVAILABILITY.md#assigned-shard-coordinates)
   from the original core, population and validator position. On core one
   validator zero needs shard 3 on Tiny and 342 on Full. The validator
   position remains the signer identity.
2. Call `@column.start` on fresh storage for the target's row count.
   Each export occupies a row. One proof page follows per group of up to
   64 exports. Empty exports need no rows.
3. Pass the assigned shard's audit chunk to `@column.audit` and each segment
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

## Retention and requests

[Retention](retention.xlls) uses a caller-owned store per column. Pass
`@custody.start` the column and separate obligation slots. Use one
`%CustodyClock` for every view. Under a shared lock call
`@custody.advance` with trusted unsigned JAM seconds before timed
operations. Stop on failure. Persist its high water mark and the store
before using or publishing the results. Restore both before processing
requests after restart. A regressing clock is rejected. An unavailable
clock cannot authorize disposal.

Pass `@custody.attach` the target and the hash of the accepted block that
introduced this assignment. Keep that hash live. A complete verified
delivery establishes custody. For matching assignments on two forks,
attach each origin separately. Use the same origin for a descendant
that simply carries the original assignment. A different target needs a
new store. Keep immutable bytes pinned until all referencing stores
release them. Never mutate a column behind an active store.

The caller supplies authenticated ancestry from accepted chain history.
For a common assignment that branches into independent audits, use
`@custody.split` with the open origin and the two distinct accepted child
hashes **before** reporting either completion. New IDs must never be
reused. The split records two fresh obligations and closes the original.
Descendants now refer to their branch ID. Additional branches can attach
independently. Duplicate registrations and delayed completion of a closed
ID cannot close the surviving branch or change its deadline. Failure
leaves the common hold intact. Retry with more slots or fresh complete
data when needed. Never discharge a shared duty on one branch's result.
A reorganization alone is not audit completion.

The Gray Paper specifies 28 days for exports. Our conservative local
anchor is successful verified attachment. Each distinct origin extends
retention through another 2,419,200 seconds from its attachment time.
A duplicate does not move the deadline. Reject deadline overflow and
insufficient obligation storage. `@custody.holds` checks the exact
origin, assignment, live audit duty, deadline and all retained proofs.
A failure prevents a local assurance. It never establishes invalidity.

After authorizing the requesting validator externally, route by the
original assignment and column. `@custody.audit` serves the verified
audit chunk while at least one audit is outstanding. Use
`@custody.audited` for each established completed audit independently.
`@custody.row` serves an export or proof page strictly before the last
deadline, including after audit completion. Both return borrowed views.

Call `@custody.release` after outstanding requests finish. It detaches
the audit view when every duty is discharged and the row descriptors
when retention expires. Empty exports have no timed rows. Keep shared
proof material live for whichever class remains. After detaching either
class start a fresh column for a new assignment. Preserve the obligation
history to distinguish replays. The caller owns persistence and recovery.

## Collecting peer statements

Use [collect.xlls](collect.xlls) with an accepted parent hash, chain
configuration, prior active validator order and assignments surviving
judgments. Call `@assurance.collect(head, items, slots)` on unordered
`%Assurance` values. Keep destination records disjoint from inputs.
The result borrows the bitmaps and signatures and orders records by
validator index. No record is written on failure. Invalid signatures,
inconsistent widths or padding, absent core votes and repeated signers
reject the batch. A clear bitmap still requires a valid signature.

Use the result with [Assurances](../stf/ASSURANCES.md). Its transition
checks strict order again and applies the supermajority before expiry
and validator resizing. Peer signatures attest to their own custody.
They do not provide evidence of local possession.

Run `tools/native-xllc test tests/assurance/collect.xlls -O0` and repeat
at `-O3` for reversed input order, duplicates and changed parents.

## Issuing a local statement

Use [issue.xlls](issue.xlls) with the same accepted head as collection.
Provide a registered prior validator key and index, the current
obligation ID per assigned core and the local store views. The caller
selects and validates the ancestry. The original population, signer,
report and duty must still match. Only complete live custody sets a bit.
Partial coverage and the all-zero bitmap are valid. Advance the shared
clock before requesting and again before accepting a delayed response.

1. Supply separate `%AssuranceSpace` for each step with report scratch
   for the largest relevant assignment. Serialize requests against clock
   and custody changes. Call `@assurance.request`. It returns a borrowed
   bitmap, message, index and registered public key.
2. Before asking the external provider to sign, durably reserve one
   message per registered key and parent hash. This is local policy.
   Share the reservation across forks and restarts. An uncertain reply
   stays reserved. Pass the exact 45 bytes to the signer. The preimage
   is ASCII `jam_available` followed by BLAKE2b-256 of the parent hash
   and the fixed-width core bitmap.
3. Keep the original request immutable. Call `@assurance.accept` with
   the current head, custody, clock, original request, response and
   fresh space. It recomputes coverage and verifies the returned
   signature. Publish only a successful result. Its bitmap borrows the
   second space and its signature borrows the response through admission.

Key custody, serialization of signing and transport are external. Run
`tools/native-xllc test tests/assurance/column.xlls -O0` and repeat at
`-O3` to check assignment changes, local identity and signed empty coverage.
