<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Signed fork selection

Follow the [signed replay setup](../stf/README.md) with the pinned SRS,
the [Bandersnatch verifier](../../lib/crypto/bandersnatch/README.md) and
Node.js for [public validator keys](../validator/README.md). From the
repository root, run the two setup capacities in separate processes.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/chain/signed.py build/conformance tiny
XLLC="$PWD/build/xllc" python3 -B verification/chain/signed.py build/conformance full
```

Each command runs both native optimization levels. The driver creates
an agreed synthetic genesis with all 16 state chapters and either six
or 1,023 active validators. The slot schedule is an explicit genesis
input. Only slots one through three are used. Fallback slots point at
public test keys. Ticket slots contain the corresponding independently
generated seal outputs and attempt zero. Unused schedule positions repeat
the first item. This fixture has no contest submissions, epoch changes,
queue entries, service accounts or retained work. The initial ring root
and unused key fields are placeholders.

For each schedule, the driver issues signed blocks with empty extrinsics
through the standard signed state transition on two paths.

```text
genesis ─── A (slot 1) ─── B (slot 3)
        └── C (slot 2) ─── D (slot 3)
```

It restarts from the same genesis to derive C and D. A damaged seal must
leave the entire parent unchanged. Python independently calculates the
binary trie commitment to each complete state map. The native fork test
receives only accepted header bytes, checked posterior roots, the
post-transition schedule entries and the unchanged validator keys and
seed. It verifies the seals again while opening the empty audit views.
Substituting the genesis root for A's posterior root must fail.

With A, B and C, the local latest-slot rule picks B. Once D arrives,
both slot-three tips are excluded. The protocol result is a tie between A
and C on the ticketed chain. On the fallback chain genesis also ties.
The local rule chooses C. An explicitly supplied finalization of A
excludes C and leaves A as the only eligible head. This finalization is
a test input. The harness does not construct a GRANDPA proof.

Run the [historical Tiny regression](../stf/README.md) separately on
merged master. The fork harness uses no historical post-state as input.
