<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Accumulate service host calls

[Gray Paper v0.8.1 Appendix B](../vendor/graypaper/text/pvm_invocations.tex)
defines lookup (ΩL), read (ΩR) and info (ΩI). Import
`<rx-stf:hostread>` in an Accumulate callback after common dispatch.
Pass the [service journal](ACCOUNTS.md), invoking service identifier,
gas, registers and standard guest RAM. Read also takes two disjoint
scratch buffers for the key and its state-key preimage, with capacities
of r9 and r9 + 4 bytes respectively. Keep scratch, journal and RAM
disjoint. Scratch may be overwritten even on failure.

| Call | Inputs after the service selector in r7 | Gas |
| --- | --- | --- |
| `@host.lookup` | r8 hash pointer, r9 destination, r10 offset, r11 length | 600 + mem(248, r11) |
| `@host.read` | r8 key pointer, r9 key length, r10 destination, r11 offset, r12 length | 2407 + mem(1736, r9) + mem(248, r12) |
| `@host.info` | r8 destination, r9 offset, r10 length | 703 |

Here mem(rate, length) rounds each product up to units of 1024.
Gas is charged first. Only the all-ones 64-bit selector means self.
Source reads precede account presence checks. A missing account or
record returns NONE without accessing the destination. A present value
returns its full length and copies only the clipped span. Unreadable
input or an unwritable span panics without publishing a prefix or
changing r7.

The 112-byte info encoding includes the checked minimum after both
balances. Appendix B specifies eight bytes for that field and gives
no encoding for larger mathematical minima. A present account whose
minimum exceeds u64 therefore raises `&HostError::Unrepresentable`
even for a length query. Gas has already been charged. A malformed
journal raises State and inadequate caller scratch raises Resources.
On any host error discard the invocation and restore its initial journal
mark. Guest replies travel separately as `%Reply` values.

See the [focused service read cases](../tests/stf/hostread.xlls).

## Writing storage

Import `<rx-stf:hostwrite>` for Appendix B ΩW. Call
`@host.write(view, self, modified, gas, regs, ram, scratch)` with a
live journal, an append-only `%Modified` set and `%StorageScratch`.
Provide disjoint buffers for the r9 key bytes, r11 value bytes and
r9 + 4 bytes of state-key workspace. The key starts at r8 and the
value at r10. A zero value length deletes the entry.

Charge 2442 + mem(3358, r9) + mem(216, r11). After source permission
checks, an unknown r7 target returns WHO. Only the target itself or
its effective supervisor can write. Other callers receive HUH.
Insufficient combined balances or counter overflow return FULL.
A successful call records the target once and returns the previous
value length or NONE. The journal and modified set commit together.
Preserve their live prefixes when saving a checkpoint. State also
covers journal staging failure, including insufficient journal space.

See the [write cases](../tests/stf/hostwrite.xlls).
