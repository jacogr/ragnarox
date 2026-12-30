<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Accumulate invocation

[Gray Paper v0.8.1 Appendix B](../vendor/graypaper/text/pvm_invocations.tex)
defines ΨA, initializer I, mutator F and collapse C. Use
`@accumulate.run(request, services, scratch)` from `<rx-stf:accumulate>`.
Import `%AccRequest`, `%AccControl`, `%AccScratch` and `%AccResult` from
`<rx-stf:accstate>`. The service journal and scratch must be exclusive.

## Inputs and ownership

Supply the current slot, posterior entropy, service identifier, gas
allowance and selected chain configuration. Control carries privileges,
authorization queues and the encoded staging set. The §12 caller supplies
already filtered incoming transfers and work operands in order, as
described in [fetch preparation](../pvm/README.md#preparing-fetch-inputs).
All borrowed input bytes and views must remain valid and immutable.
Use disjoint buffers for the following scratch fields.

| Field | Required capacity |
| --- | --- |
| pages | Standard program, arguments and any later heap growth |
| bytes | 122 protocol bytes and the counted input sequence |
| entries | One byte view per input |
| modified | One identifier per distinct modified service |
| storage | [Key, value and state-key scratch](HOST.md) |

Keep the scratch object itself live. The returned yield borrows its
32-byte output field, or is empty for no yield. The modified set borrows
the live prefix of the identifier buffer. Control may borrow the original
request's backing storage. Consume these views or copy them before
reusing the corresponding storage. The selected service journal owns its
own changes independently of scratch.

## Execution

An absent account returns zero gas used and no effects. For a live
account, credit ordinary and supervisor transfers separately, marking the
recipient once if any transfer is present. Missing or oversized code
retains these effects without executing. Initializer I derives the first
public candidate from the low four little-endian bytes of the BLAKE2b-256
digest over the encoded service, entropy and slot. The collision search
wraps below the reserved top 256 identifiers.

Start the standard machine at PC 5 with the concatenated general naturals
for slot, service and total input count. The generic runner handles
instruction charges. Calls 0 through 6 use [common dispatch](../pvm/README.md#appendix-b-dispatch)
and [service operations](HOST.md). Checkpoint (19) costs 103, writes
the remaining gas to r7 and saves the regular effects and journal mark.
Yield (27) costs 98 and reads a 32-byte hash at r7, returning OK on success.

A trap, page fault or gas exhaustion selects the latest checkpoint,
initially the post-credit state. A regular halt selects current effects.
An accessible 32-byte return overrides the current yield. Other return
lengths and inaccessible ranges leave that yield in place. Gas used is
the difference between the initial and final balances for either choice.

A local error publishes no journal prefix, including any checkpoints.
Discard scratch on failure.

See the [initialization](../tests/stf/accinit.xlls) and
[guest execution](../tests/stf/accumulate.xlls) cases.

## Service authority

Upgrade (21) charges 1028 and reads the code hash from r8 before
resolving r7. A service or its effective supervisor can replace its
code hash and minimum gas allowances from r9 and r10. Supervisor (29)
charges 1000. Only the current effective supervisor can hand off the
role. The new authority is bound to the creation slot of the service
in r8. Both selectors accept the self sentinel.

Eject (23) charges 458 and treats r7 literally. A supervisor can remove
another service with zero items created before the current slot. Both
balances go to the caller's ordinary balance. An unrepresentable sum
aborts the invocation locally. The journal and modified set commit
both accounts together. See the [authority tests](../tests/stf/hostcontrol.xlls).

## Service creation

New (20) charges 3855 and reads the 60-byte descriptor at r10.
The funder in r7 pays the new account's checked minimum, including
the pending code request. Bit zero of r9 selects supervisor funds
and bit one selects a supervisor credit. Only the manager may grant
gratis storage. A registrar can request a reserved identifier in r8.
Otherwise the current public candidate is used and the next search
starts 42 positions ahead. Per ΩN, the funding identifier enters
the modified set and the new account appears in the journal.
See the [creation tests](../tests/stf/hostnew.xlls).

## Transfers

Transfer (22) charges 575. The source and destination selectors in
r7 and r8 accept the self sentinel. Mode r9 selects the source balance
with bit zero and the destination balance with bit one. The amount
is in r10. Address zero in r12 selects immediate credit. An internal
move must change balances and the post-move deposit check includes
both changes.

A nonzero r12 supplies a 128-byte memo. On success the guest also
pays r11 gas and only the source is debited. Supply one scratch
transfer slot and 128 memo bytes per deferred transfer. Result
transfers borrow both arrays until scratch reuse. Their order and
live prefix follow the selected checkpoint. See the
[transfer tests](../tests/stf/hosttransfer.xlls).

## Preimage requests

Query (24), solicit (25) and forget (26) charge 643, 2193 and 3250
respectively. Each checks r9 against the preimage length domain before
reading the 32-byte hash at r8 or resolving r7. Query packs the count
and up to three slots in r7 and r8. Missing and pending requests have
distinct encodings. Mutations require the service or its effective
supervisor. The journal applies deposit checks and the configured
expunge period. See the [request tests](../tests/stf/hostrequest.xlls).

## Provisions

Provide (28) charges 3980 plus mem(2264, r9). A matching pending
request permits one copy of the blob per recipient. The journal
remains unchanged. The §12 caller applies the selected provisions
after merging accounts. Supply one provision slot per accepted pair
and enough blob space for the retained prefix plus the next candidate.
Result views borrow these buffers until scratch reuse. See the
[provision tests](../tests/stf/hostprovide.xlls).

## Privileges, queues and staging

Bless (16) charges 422 plus 20 per record even for an omitted dictionary.
All-ones scalar words retain individual roles. An all-ones array pointer
preserves the prior array and an all-ones packed assigner preserves one
core. The always-accumulate dictionary accepts arbitrary guest order
and rejects duplicate service identifiers. Permissions are evaluated
before rejecting out-of-range role identifiers.

Assign (17) charges 1818 and reads 80 hashes before checking the core,
authority and new assigner. Designate (18) charges 1100 plus 302 per
validator. Only the delegator may replace the staging set with a valid
number of complete 336-byte key records. Both input and output staging
views contain the full C(7) chapter including the natural validator count.

Control results borrow prior backing and caller scratch until reuse.
Assign needs 2564 bytes per core for its first private copy of queues
and assigners. The first successful Assign after a checkpoint that
retained such a copy needs a second pair. Later checkpoints alternate
between those two pairs, so even repeated writes across checkpoints
need at most 5128 bytes per core in total for Assign. A Bless between
writes replaces the current assigner view independently of queues.

Also reserve a natural count plus 336 bytes per validator for each
Designate and four bytes per core for each new Bless assigner array.
Leave room at the end for the next candidate, including 12 bytes per
proposed dictionary entry.
Supply one persistent always slot per retained entry and one temporary
slot per entry in the largest proposed dictionary. Subsequent changes
never overwrite a checkpoint's arrays.

See the [role](../tests/stf/hostroles.xlls) and
[privilege](../tests/stf/hostbless.xlls) tests.
