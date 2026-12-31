<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Reconstructing a GRANDPA round

[Section 3.1](https://arxiv.org/pdf/2007.01560#page=7) defines the
estimate and the condition for completing a round. Ragnaröx uses the
[strict threshold](SUPPORT.md) and follows the
[reference implementation](https://github.com/paritytech/finality-grandpa/blob/409034d4b254eaf6b48184cf696d50f02e0f4da1/src/round.rs#L523-L604)
in requiring an observed precommit quorum for completion and limiting
the local candidate to the prevote GHOST or one of its ancestors.

## Decisions from one snapshot

Call `@round.observe` with the authorized proof context, round and two
immutable lists of signed statements. Supply disjoint phase descriptors
and weight buffers as for `@finality.tally`. The two sequential calls may
share message scratch. Keep signed input and descriptor storage alive.
Discard work buffers on failure. Rebuild from the retained statements
when new messages or blocks arrive.

A local safeguard counts the union of equivocating voter positions
across phases. One voter equivocating twice counts once. Different
targets across phases alone are ordinary votes. If the union exceeds
the fault budget, stop using the round. The unsafe result preserves both
sets of evidence indices and suppresses all decisions. Phase tallies
remain diagnostic only. This safeguard also applies to [catch-up
proofs](PROOFS.md) that pass individual phase authentication.

Every header must belong to the authorized interval. An alternate
posterior on a known header in the local log supplies potential weight
only. A second distinct statement establishes equivocation. The compact
packet still requires an exact posterior on every singleton.
Retain pending evidence separately until missing blocks are available.

`@round.evaluate` is the arithmetic step for matching tallies. Missing
indices are -1. Without a prevote GHOST there is no decision. Until
enough precommits arrive the GHOST bounds the estimate. Then walk from
the GHOST toward genesis to find two inclusive ancestors.

* The deepest one with possible precommit quorum is the estimate.
* The deepest one with actual precommit quorum is the local candidate.

A strict ancestor estimate makes the round completable. An estimate at
the GHOST also requires every child to fall short of possible quorum,
including a hypothetical unseen child. Late prevotes can move the GHOST.
Always recompute before using a decision.

## Catch-up

`@round.catchup` authenticates a later round from compact signed evidence,
rebuilds the two tallies and checks completion. The local profile requires
the exact recomputed candidate, compatible finalized ancestry and a
representable successor. Supply every retained statement for that set
and round in `%RoundMessages`, separate from the decoder buffers. Allow
space after each decoded list for all its local descriptors. After
checking the packet on its own, the engine checks the combined lists.
A single local statement can expose an additional equivocation against
a signed statement in the packet. Even a safe but changed candidate
requires refreshed evidence. It returns a proposed cursor and round view.
Neither this function nor ordinary observation changes durable state.
Before adoption check local safety evidence, audit eligibility and the
active authority revision. A candidate at the first authority change
requires a handoff instead of continuing under the old set.

Run `tools/native-xllc test tests/finality/round.xlls -O0` and repeat at
`-O3`. Run `XLLC="$PWD/build/xllc" python3 -B verification/finality/proof.py`
for independently signed Tiny and Full proofs.

## Commit timing

Use `@round.past` for the step condition before applying a local
candidate. `@round.commit` checks this same condition for a received
justification after independently authenticating its precommits. A
commit for the current round waits until the precommit step has passed.
A later cursor also suffices. A delayed justification still has to
strictly extend the finalized branch under the active electorate. No
local prevotes are required to authenticate this external evidence.
Before applying the result, combine the decoded precommits with all
locally retained votes for that round, check both phases using
`@round.observe` and stop on failure or an unsafe union. The timing check
alone cannot establish local safety.
Use `@proof.commit` alone to validate and retain an early packet.
