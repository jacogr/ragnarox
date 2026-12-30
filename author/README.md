<!--
Copyright (c) 2026 ragnarox contributors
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
