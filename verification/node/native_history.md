<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native Tiny history fixture

Run `python3 -B verification/node/native_history.py` from the repository root
with the native toolchain, vendored public SRS and offline verifier dependencies
available. The test uses a new private directory. It links the Bandersnatch and
BLS verifiers with fail-only author callbacks. No listener or signing provider
is needed.

## Public input

`epoch.bin` contains 37,602 bytes. Its SHA-256 digest is
`ce51c8f5b3842cbe17092681f06d606e71442402af825cfe1c4b4646e63d27ec`.
The source is the stopped public Tiny slot-61 pair used by the
[offline author probe](../../node/README.md). Only public input bytes are
included. Each frame has a four-byte unsigned little-endian length and an
unmodified payload. There are exactly 65 frames.

To reproduce the selection from the original two stopped position-one
archives, use their verified rows and the epoch grid genesis hash
`161748ef07cec83b05dd71d3c6a3c599ccb5b9966e7f05daf58f0955def32f7b`.

1. Require both genesis records at B plus the hash to agree. Emit that
   15,192-byte RXB1 once, including its 19-entry posterior. The controller
   supplies the RXN1 prefix and position two separately.
2. Select the unique accepted H link per slot from the dense source for
   slots 11–60 inclusive, then the second source for slots 43–56 inclusive.
   Verify each link, header hash, record checksum and state commitment.
   Emit only the decoded block wire from each corresponding B record.
   The 58 ordinary wires are 304 bytes each and the six epoch wires are
   753 bytes each. All end in seven zero bytes for the empty body.
3. Check that the histories agree at 42 and diverge at 43. The dense
   branch starts from genesis. On the second branch, 43 extends 41, 44
   extends 42, 52 extends 50 and 53 extends 51. Every other child follows
   the preceding slot of its source. Verify the digest and exact EOF.
   A new timed run can select a different history.

## Scope

The controller keeps an exact tip outside the store between checked closes.
On separate cold opens it exercises a caller limit of 64, missing backing
with one available entry, and the same eligible slot with backing. One
intercepted VRF request confirms that the last case reaches the author.
The next distinct remote child refused at 64 is accepted with capacity 65.
The subsequent full-store remote test deliberately uses a duplicate.
Genesis occupies index 0. The dense slots 11–60 occupy indices 1–50,
so index 32 is slot 42. The best head initially reaches slot 60.
Index 51 introduces a conflicting slot 43. Both slot-43 headers and their
descendants become ineligible while all remain retained. The best head
returns to slot 42 and stays there on cold replay. Genesis remains finalized.
A short restore must fail, while the full archive can reopen repeatedly.
Every non-appending call preserves the physical journal and exact tip.
This verifies offline history and capacity checks only. It grants no
signing authority and makes no process-loss or readiness claim.

## Pinned read-only branch replay

Three additional cold calls use `resident.inspect` on the same full
archive. The first rejects a 64-entry chain slice before importing any
child. The remaining two restore all 65 records, including both forks,
best slot 42 and maximum observed slot 60. They count attempted write
transactions and direct writes separately and require both counts to be
zero. The earlier intercepted author attempt is the baseline. Inspection
does not invoke either the author or remote admission controls.

This exercises branch recovery with an external exact identity and tip.
It bypasses driver startup, RXD1 binding and custody advancement. It cannot
establish general signed readiness or permit any subsequent mutation.

## Initial cursor

A separate one-record archive uses the pinned epoch genesis, the RXN1
binding and a matching RXD1 clock digest. A read-only check at revision
one requests initial progress. It cannot authorize a write. Exercise
failed reads and finishes, stale revision, ineligibility and short capacity
before returning the lease. A writable reopen recomputes the decision,
then publishes F, RXGJ for revision two, RXGF and M together. Compare
the exact mutation order, sealed references, revision and complete log.

A lost commit reply fails startup. Reopen the independently checked new
tip with one accepted record and require replay without another write.
An occupied selector, progress tip or next journal key must defeat
creation without changing the prior log. These are branch checks only.
They grant no signing rights and do not start a driver.

## Selection recovery

Run the default command and repeat with `--inline` to cover both the
arena and stack selection buffers. Only the arena has a removable spare.
Both layouts inspect an eligible and an ineligible catalog with identical
head identities, reject a matching hash with an inconsistent root, and
refuse a stale head revision.

The bridge stops after importing the first child by refusing the next
writer transaction. Cold replay must publish only M, keeping finality
at genesis. A lost commit reply and a failed reload after a successful
commit both fail recovery. Check all three resulting journals against
the same expected bytes and inspect each new tip without a second write.
