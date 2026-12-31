<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# GRANDPA vote profile

The [Gray Paper](../vendor/graypaper/text/best_chain.tex) specifies a
vote over the entire signed header and its **posterior** state root.
Two roots on one header describe distinct targets. The header's prior
state field cannot provide this commitment. The profile below defines
local interoperability choices for Ragnaröx. It makes no claim of
wire compatibility with another GRANDPA implementation.

See [commit and catch-up evidence](PROOFS.md) for compact signed lists.

## Electorate

Supply a trusted chain anchor (32-byte signed genesis header hash), a
unique u64 set ID and ordered, externally authorized Ed25519 public keys.
Use one immutable mapping per chain and ID. Never reuse an ID for a
changed set. Key enrollment must establish valid, canonical public keys.
This codec checks widths, bounds, the Safrole null key and signing
position. It also checks that the signing key decodes and is outside
the small-order subgroup using the pinned library. Only the first
occurrence of identical key bytes can vote. Disabled positions still
count toward the denominator.

[Section 2 of the GRANDPA paper](https://arxiv.org/pdf/2007.01560#page=5)
describes agreement with n − f voters and separately defines a
supermajority using (n + f + 1) / 2. With f = floor((n − 1) / 3)
these differ for JAM populations divisible by three. We use **n − f**
for agreement, possible support, catch-up and justifications, consistent
with the [pinned finality-grandpa threshold](https://github.com/paritytech/finality-grandpa/blob/409034d4b254eaf6b48184cf696d50f02e0f4da1/src/voter_set.rs#L175-L179)
for equal weights.

| Positions | f | Alternative | Required |
| ---: | ---: | ---: | ---: |
| 6 | 1 | 4 | 5 |
| 1,023 | 340 | 682 | 683 |

Use `@voter.valid` before applying `@voter.threshold` to the full count.
A zero count is invalid. The threshold helper returns zero for that
input. `@voter.enabled` identifies an individual signing position.
Counting and round safety require separate checks.

Under the local handoff rule the old set finalizes the first change
boundary before the new set takes over. Never mix sets or vote past
a pending change. The caller must enforce this and persist handoff
with the finalized anchor.

## RXGV1

[The vote codec](vote.xlls) signs the exact concatenation below.
Integers use little endian.

| Offset | Field |
| ---: | --- |
| 0 | Five ASCII bytes RXGV1 |
| 5 | Genesis hash, 32 bytes |
| 37 | Electorate ID, u64 |
| 45 | Round starting at one, u64 |
| 53 | Phase, u8. Primary proposal 0, prevote 1, precommit 2 |
| 54 | Zero-based voter position, u16 |
| 56 | Canonical signed header, H bytes including seal |
| 56 + H | Posterior state root, 32 bytes |

The signed wire appends exactly 64 bytes of Ed25519 signature. The
header codec determines H. Derive the target hash as BLAKE2b-256 of
the header. Never transmit an alternative digest. The preimage needs
H + 88 bytes and the complete wire needs H + 152.

* `@finality.message` constructs the preimage. Check the current
  electorate, round, primary, accepted ancestry, posterior commitment
  and audit eligibility before local voting. Durably reserve the exact
  decision before contacting an external signer.
* `@finality.verify` verifies the response against immutable inputs.
  `@finality.encode` verifies and returns the signed wire. Use disjoint
  destination buffers. Discard scratch contents on failure.
* `@finality.decode` authenticates one exact wire and derives its hash
  in a disjoint 32-byte caller buffer. Keep that buffer and the wire
  live while using the result. Authentication alone does not establish
  block admission, a valid seal, current round or voting eligibility.

Run `tools/native-xllc test tests/finality/vote.xlls -O0` and repeat
at `-O3`. Run `python3 -B verification/finality/vote.py` with Node.js
to check independently constructed messages using public test keys.
The structural headers in these codec tests are synthetic. They test
framing and signatures separately from block admission.

See [phase support](SUPPORT.md) for verified vote accounting, unresolved
targets and the fixed-denominator quorum rule.
For the voting lifecycle see [round estimates](ROUNDS.md),
[step timing](STEPS.md), [authority changes](AUTHORITY.md),
[external signing](SIGNING.md), [compact proofs](PROOFS.md) and
[durable application and replay](APPLY.md).
