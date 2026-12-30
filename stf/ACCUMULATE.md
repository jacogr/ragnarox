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
Discard scratch on failure. The known calls still tracked by #384 raise
`&HostError::Unsupported` until implemented. Deferred transfers and
provisions are empty until the corresponding host calls land.

See the [initialization](../tests/stf/accinit.xlls) and
[guest execution](../tests/stf/accumulate.xlls) cases.
