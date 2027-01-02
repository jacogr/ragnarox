<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Authoring

## Ticket issuance and collection

Use `<rx-author:tickets>` with the [linked verifier](../lib/crypto/bandersnatch/README.md).
The [Safrole rules](../vendor/graypaper/text/safrole.tex) use the pending
set and η₂ *after* rotation. Start from the exact selected prior, staging
keys and post-judgment offenders. Call `@author.round` with the proposed
slot and an inclusive wall-clock slot ceiling. The resulting view borrows
these inputs and a dedicated Safrole workspace. Keep them immutable and
use separate storage for later calls.

For local issuance, use `@author.request` with the pending index, public
key and attempt. Check attempts against `ceil(2E / pending count)` before
narrowing them to an octet. The request constructor checks the resulting
byte, the submission window and key position. Send the domain and ordered
ring to the external provider with empty auxiliary data. The provider
returns both a Ring proof and a private Thin proof for the same key and
domain. Only the Ring proof goes on the network. Disclosing the Thin
proof or the local request could identify the issuer.

Call `@author.issued` against the current round, retaining the original
request and its domain buffer. This checks both proofs and requires their
identifiers to match. Retain the verified identifier, attempt, seed and
local public key privately to recognize a future winning slot. The
returned submission borrows the Ring proof. No private key enters the
native author.

Pass at most one block's worth of submissions to `@author.collect`.
Invalid proofs, attempts or window violations reject the batch. The
collector sorts by verified identifier and drops duplicates and losing
scores. It uses the same accumulator checks as import for each sorted
prefix. When the contest is full, a candidate must beat the worst
remaining score after accounting for all better new candidates. On
rotation, the old accumulator still excludes duplicate identifiers.
Selection among larger pools is caller policy.

The destination must be disjoint from every input. Reserve 785 bytes per
selected ticket. The returned entries omit the count byte added by the
extrinsic codec. Repeat [Safrole preparation](../stf/SAFROLE.md) with the
final batch and use ordinary signed import before accepting a block.

## Verification

Run the public fixture commands **sequentially within one checkout**.
They share the linker output `build/bandersnatch/audit-fixture` with
the audit, assurance and signed fork fixtures. Let one command finish
before starting another, including when switching profiles.

Run `tools/native-xllc test tests/author/contest.xlls -O0` and repeat at
`-O3`. For linked checks, follow the [signed replay setup](../verification/stf/README.md)
and run from the repository root.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/author/tickets.py build/conformance
```

The test uses the locked upstream library and public validator test
seeds. It builds each ordered ring once for proof generation, then checks
both optimization levels on Tiny and Full. This small batch exercises a
real epoch rotation, local identity binding, stale randomness, duplicate
removal, short output storage and the importer's own ticket validation.

## Proposal assembly

Use `<rx-author:assembly>` with a selected `%ChainTarget` and the decoded
prior from its verified posterior map. Pass an unsigned count of whole
seconds since the JAM epoch. `@author.ceiling` divides by six and saturates
at the maximum wire slot. The block slot must strictly exceed the parent
slot and can equal the ceiling.

1. `@author.assemble` checks the signed parent header identity and slot,
   encodes the supplied extrinsic, computes its five-part commitment,
   verifies disputes and derives the offender and Safrole markers. It
   selects the first occurrence of the local public key in the rotated
   active set. A fallback key must match directly. A ticket needs proof
   of ownership in the next step.
2. Ask the external provider for a Thin proof on `signer.domain` with
   empty auxiliary data. `@author.entropy` verifies this proof, checks
   the winning identifier if present and returns the entropy domain.
   Obtain a second empty-message proof for that domain.
3. `@author.unsigned` checks both responses and produces the canonical
   unsigned header and its BLAKE2b-256 digest. Before requesting a seal,
   atomically reserve the actual signer key and slot against the current
   eligible parent, posterior root, selection revision and digest. Only
   a newly committed reservation permits a signing call. A timeout or
   uncertain result leaves the slot unavailable for another signature.
4. Sign the exact unsigned message in the original seal domain. Pass
   the returned seal to `@author.sealed` to check the signed header
   against the request and append the frozen body. Import the bytes
   with the ordinary [signed transition](../stf/TRANSITION.md). Check
   live selection again before releasing the proposal.

These low-level helpers perform no storage or signing calls. They trust
the snapshot provider to authenticate the prior map and root. Keep the
assembly, provider responses, target and workspace immutable until the
whole operation finishes. Use disjoint body, slots, sets, scratch,
message, temporary and output buffers. Size the body for the encoded
extrinsic and the scratch for encoding and commitment projections.
The sets buffer holds the dispute marker and resulting judgments.
Discard all temporary views on failure.

The following test-only calls use synthetic schedules, empty bodies and
public identities without durable storage. They compare complete block
bytes against the Python encoder, reimport and reconstruct trie roots.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/author/assemble.py build/conformance tiny
XLLC="$PWD/build/xllc" python3 -B verification/author/assemble.py build/conformance full
```

## Signed contest

Run the following separately from the normal test suite with the same
public test setup. The Full prover can take several minutes. Each process
generates its proofs once and runs both optimization levels.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/author/contest.py build/conformance tiny
XLLC="$PWD/build/xllc" python3 -B verification/author/contest.py build/conformance full
```

The agreed genesis uses distinct entropy hashes, a real pending commitment,
a shifted active set and a fallback schedule drawn from that set. The test
submits 13 or 601 externally issued tickets through signed blocks, with
each batch presented in reverse order. It holds back the best ticket until
the accumulator is full and checks which ticket is displaced.

The first tail block announces the complete outside-in schedule. Two
children of that block exercise an adjacent epoch with a winning ticket
and a skipped epoch with fallback. The test checks the epoch markers,
rotated entropy, exact imported sealer, absence of accumulated reports
and independent posterior trie roots. These local fixture branches use
distinct slots and carry no extrinsics beyond ticket submissions.

## Durable signing

Use `<rx-author:reservation>` with a chain-specific [store](../storage/README.md).
Read the eligible heads and retain their revision before building the proposal
from the selected snapshot. Keep the two fixed-domain VRF proofs separate
from the one call that signs the unsigned header.

Call `@author.reserve` with that original selection, the assembly and the
verified unsigned request. It reconstructs the canonical message, checks
the digest, parent hash and posterior root, and calls the atomic storage
reservation. Only `Acquired` permits a single external header signing call.
The reservation key uses the actual public key and slot even when validator
indices change. Never request another signature on timeout, an unresolved
commit, provider failure, a pending row or a different proposed message.
A lost slot is preferable to a duplicate proposal.

After a response, call `@author.sealed` and run ordinary signed import
on a private snapshot. Pass those accepted bytes to `@author.complete`
with disjoint output storage. It rechecks the seal, entropy proof and
complete wire before storing against the original selection.
Discard output on failure. A completed retry returns the cached bytes,
which borrow the row workspace. A historical read does not authorize
signing or publication. Always check the live selection and pass recovered
bytes through ordinary signed import before use.

The durable fixture opens a fresh native archive owner for each import,
snapshot, reservation and completion. The controller checks the journal
against the exact tip after close, including after a lost response, a
malformed seal and a change of heads. It checks both sibling maps and
their signed bytes after reopening. The default is `-O3`. Use `--level 0`
for a diagnostic build.

Both modes require the [linked verification setup](#verification), including
the conformance SRS and the locked Cargo dependencies for offline builds.
To check only genesis import, stale tip refusal in the second library,
and unchanged archives after reopening, use the unsigned control.

```sh
make setup
python3 -B verification/author/durable.py build/conformance tiny --archive-only
python3 -B verification/author/durable.py build/conformance full --archive-only
```

For the complete public proposal schedules, run the signed fixture.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/author/durable.py build/conformance tiny
XLLC="$PWD/build/xllc" python3 -B verification/author/durable.py build/conformance full
```
