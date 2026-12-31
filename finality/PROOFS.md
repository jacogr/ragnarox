<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Commit and catch-up evidence

[The GRANDPA paper, sections 2–3](https://arxiv.org/pdf/2007.01560#page=5)
defines equivocations and commit messages. This [local codec](proof.xlls)
uses the [RXGV1 vote profile](README.md) and its fixed threshold. The
sender omits repeated headers. Verification reconstructs each complete
signed preimage from accepted history. This requires local block and
state availability. Fetch missing history and retry before using the
evidence. The compact wire is specific to this profile.

## Trusted inputs

Supply an immutable accepted `%Chain` and an independently authorized
`%ProofContext`. The latter contains the ordered electorate, the index
of its finalized activation base and one change flag per accepted entry.
Mark an entry when its ordered active Ed25519 keys differ from its
parent's. Neither the base nor the flags come from the peer.
`@proof.allowed` checks the anchor and branch from the base through
its first change inclusive. Use it with authenticated history and a
validated set. An unrelated branch's change has no effect on that walk.

## Wire

Each field uses the order below. Integers are unsigned little endian.

| Field | Bytes |
| --- | ---: |
| ASCII RXGJ1 for a commit or RXGC1 for catch-up | 5 |
| Signed genesis header hash | 32 |
| Electorate ID | 8 |
| Round, starting at one | 8 |
| Set base header hash and posterior root | 64 |
| Claimed finalized header hash and posterior root | 64 |
| Prevote list, only for catch-up | 2 + 130 per entry |
| Precommit list | 2 + 130 per entry |

A list begins with a u16 entry count. Each entry contains a u16 voter
index, the signed header hash, its signed posterior root and the
64-byte RXGV1 signature. The list supplies the phase. Both lists
use the same chain, set and round. Sort by increasing voter index.
For an equivocation include exactly two distinct targets for that
index, sorted lexicographically by unsigned header hash bytes then
posterior root bytes. Keep additional conflicting statements in the
local evidence archive.

Every header must exist in the authorized branch range. A singleton
requires the accepted posterior root. Two authenticated votes for
different targets are evidence of equivocation even for one header
with two roots. A pair contributes once and cannot authorize a different
posterior root for the claimed finalized block. Reject repeated targets,
third votes, invalid signatures and more than f equivocations per phase.

## Application boundary

* `@proof.commit` checks a standalone justification. Each singleton must
  support the claimed target directly or through ancestry. The target
  must have threshold support counting each equivocator once.
* `@proof.catchup` also requires a quorum of distinct positions in each
  phase. It admits dissenting singletons but still requires threshold
  precommit support for the claim. The caller must independently
  reconstruct the round, check completion, the exact finalized target
  and compatibility with local finality before adopting it. Count the
  union of distinct equivocators across both phases and other known
  votes in the same round. Stop adoption above f and retain the signed
  pairs. For example, Tiny can authenticate one pair in each list.
  If they identify different voters, the round is unsafe even though
  each list separately stays within its limit.
* `@proof.encode` takes the same chain and context, a proof, the
  catch-up flag, message scratch and a separate output buffer. It
  independently checks the lists and ignores any supplied support
  count. Only the returned bytes are valid.

Neither decoder advances finality. Apply local timing, audit,
disregard, ancestry and handoff rules before durable publication.
Standalone proof acceptance does not establish round completion.

Allocate disjoint prevote and precommit descriptor slices in
`%ProofSpace` for the supplied counts, at most n + f each. Commit
decoding needs only precommit slots. Supply message scratch of at
least the largest referenced header length plus 88. Returned votes
borrow the wire, chain and caller descriptors. Discard all scratch
on failure. Keep these inputs immutable while using the result.

Run `tools/native-xllc test tests/finality/proof.xlls -O0` and repeat
at `-O3`. Run `python3 -B verification/finality/proof.py` and
`python3 -B verification/validator/test_edkeys.py` for independent
framing, signed threshold cases and public provider checks.

## Constructing a standalone commit

Use `@proof.build` from `rx-finality:build` with the accepted chain,
proof context, round, target index, retained precommits, phase space,
proof space and a separate output buffer. This is a precommit-only
operation. The caller must enforce round progression and the combined
fault budget across both phases, reverify the returned justification,
and check current local eligibility before acting on it.

The builder authenticates all inputs, including surplus statements,
and checks the exact signed header and electorate interval. It rejects
a phase above its fault budget. It emits every supporting position in
voter order. A singleton must match the accepted posterior root and
support the target through ancestry. An alternate root alone contributes
no support. An equivocator contributes once through its first two
distinct targets, ordered by header hash then root. Additional statements
do not replace the retained pair.

Provide the [phase tally workspace](SUPPORT.md) and up to n + f
disjoint precommit descriptors in proof space. The two message scratch
slices may share a buffer. Keep the input descriptors, signed data and
output separate. The result borrows only the output. Discard earlier
tally indices and weights when reusing their workspace.

Run `python3 -B verification/finality/build.py` for Tiny and Full
thresholds, independent RXGJ1 byte comparisons and decoder replay.
