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

## Preparing a candidate

`@guarantee.prepare` in `<rx-guarantee:prepare>` accepts the duty, head,
a historical service view identified by its lookup header hash, slot
and post-state root, an initialized erasure field and a package proposal.
The caller supplies authenticated immutable snapshots and keeps them
live. Matching the lookup triple selects the service view. This operation
does not authenticate a state database.

Supply canonical package bytes, extrinsic blobs and segment evidence in
manifest order. The producer derives tagged segment roots from corrected
recent history. A dependency requiring another guarantee in the same block
is unsupported by this standalone producer. Reports can admit such batches.

Preflight checks the assignment, package budgets, service codes, gas minima,
pool, anchors, dependencies and prior pipeline before guest execution.
Authorization and refinement read historical services. The finished report
is decoded with profile limits and checked again against the head.
The candidate exposes the exact 45 signing bytes, canonical report and
distribution. It borrows the candidate workspace, duty and team key bytes.

Use the [offline buffers](../work/README.md) plus a separate writable bundle
buffer. On absence discard scratch. Missing resources and unsupported
co-batches also return absence. Rebuild under a new snapshot when the
pinned head changes.

## Signing and handoff

Keep the prepared candidate, head and all their backing storage immutable
and disjoint from subsequent destinations. Use only a locally prepared
candidate. Peer input consists of attestations, never a candidate to sign.
Rebuild from the proposal when the head changes.

`@guarantee.sign` in `<rx-guarantee:attest>` rechecks assignment, report
context and payload before invoking the caller's signer. The callback
receives an opaque context, validator index, exact signing bytes and a
64-byte signature destination. Return false on refusal. The registered
Ed25519 public key must verify the returned signature. No key material
is required by the producer.

`@guarantee.collect` takes two or three attestations including the local
one. It checks every credential, rejects duplicate indices and writes a
single canonical guarantee in ascending validator order. Supply disjoint
wire storage for the report plus five bytes and 66 bytes per signer,
and one digest slot per work item. Hand the returned wire to the block
author. The decoded item borrows this wire and the digest slots.

The signature covers `jam_guarantee` and the report digest. The head and
signing slot are separate session metadata. Comparing these fields prevents
accidental mixing of sessions but cannot authenticate their provenance.
The caller supplies the context for peer responses. Block admission uses
the actual block's Reports checks.

Use `@guarantee.peer` in `<rx-guarantee:handoff>` for another assigned
guarantor's package. Use `@guarantee.audit` for the validator's audit
chunk and `@guarantee.chunk` for each export and proof page.
Pass the authenticated recipient position in the active set at production
to both calls. The prepared candidate retains the profile and core.
The calls [derive the shard](../work/AVAILABILITY.md#assigned-shard-coordinates)
from that original assignment. Keep the signer and the returned chunk
index separate, including across changes of population. The results borrow
the prepared distribution and caller-owned proofs as described in
[availability](../work/AVAILABILITY.md). The candidate also retains its
unpadded bundle and ordered export segments for direct requests. Copy
borrowed data before reusing scratch. No network operations are performed.
