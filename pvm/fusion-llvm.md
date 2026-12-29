<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Prepared instruction combinations

The [general rules][general] and [extended rules][extended] describe
scheduling opportunities. The [prepared interpreter](interpreter.xlls)
can combine adjacent dispatches without changing bytecode, register
liveness, or the gas charged for a block. The tables use the rule names
without their common tuning prefixes and suffixes.

## Selection

Each experiment requires `-Dpvm_fusion` and its own flag. All six are off
by default. The scan starts at the leftmost unclaimed instruction. It
cannot cross a marker, even when preparation omits the marker's slot.
A scaled store takes precedence over the address pair at the same start.
An earlier indexed store can claim a store before a word pair or pointer
update. Like indexed loads, these stores keep the sum when a preceding
low-bit or right-shift rule could consume it.
A literal or multiply can claim an add before an indexed access.

| Flag | Eligibility and observable effects |
|---|---|
| `-Dpvm_fusion_indexed_store` | Word or full register sum used as the base of a zero-displacement register store, optionally preceded by a dependent immediate left shift. The shift and sum commit in order, even when the sum supplies both address and data. |
| `-Dpvm_fusion_literal_alu` | Short or wide literal used once by the next arithmetic or logical operation. Either register position qualifies. The operation retains its operand order. |
| `-Dpvm_fusion_literal_memory` | Literal used as the base of an indirect load or store, including displaced accesses and immediate stores. A register store may also read that base as data. |
| `-Dpvm_fusion_literal_jump` | Literal feeding an indirect jump. A jump with a write reads the base before overwriting an aliased destination. |
| `-Dpvm_fusion_mul_add` | Word or full register multiply feeding exactly one operand of a register add of the same width. Each word result sign extends independently. |
| `-Dpvm_fusion_wide_extract` | Full immediate left shift followed by logical right shift reading and overwriting the intermediate, with raw counts `0 <= right < left < 64`. The separate `-Dpvm_fusion_shift_uw` experiment owns left 32 and right 29–31. |

Only the first handler changes. The literal handler writes both halves
of the value, sign-extending short literals, then invokes the original
consumer at its own slot. This retains a second internal transfer. The
indexed and scaled handlers likewise use the current scalar handler,
including after a memory backend change. A fault leaves the producer's
write visible. Paid retry or direct entry at the consumer uses live
registers and skips the producer.

## General rules

| [Rule][general] | PVM mapping |
|---|---|
| LUIADDI, LUILoad | A materialized constant followed by immediate addition or a load qualifies for the corresponding literal experiment. A single existing literal needs no pair. |
| AUIPCADDI, AUIPCLoad | No PC-relative upper-immediate producer. A resolved address already encoded as a literal follows the literal rules. |
| ZExtH, ZExtW | The base fusion rule for extraction covers equal 48-bit or 32-bit shifts on a full register. |
| ShiftedZExtW | Left 32 with right 0–28 is in wide extraction. Right 29–31 is reserved for shifted-word zero extension. |
| BFExt, ShiftBitExtract | The base fusion rule for same-width extraction covers ordered counts and logical or arithmetic right shifts. Wide extraction covers the remaining legal full-width logical cases, subject to the reservation above. |
| LDADD, ADDLoad, SHXADDLoad | Fused indexed and scaled loads include nonzero displacements. The unsigned-word input variants require a separate zero extension. A sign-extended word sum cannot replace them. |
| ADDILoad | Existing `-Dpvm_fusion_add_load` covers full-width immediate addition. |
| QCELILoadStore | The literal memory experiment covers integer accesses through a materialized base. |
| FusionLogicRegReg, FusionLogicRegImm, FusionLogicImmReg | Existing `-Dpvm_fusion_logic` covers the three combinations and two immediate operations. |
| FusionMulAdd | The multiply-add experiment retains a live product and permits a separate destination. |
| FusionAddMem | Fused indexed loads and experimental indexed stores cover integer accesses. There are no floating-point register accesses. |

## Extended rules

| [Rule][extended] | PVM mapping |
|---|---|
| MOVIMMALU | Register add, subtract, multiply, AND, OR, XOR, AND with complement, OR with complement, XNOR and signed or unsigned extrema. Immediate consumers include add, AND, OR, XOR and left or right shifts. |
| MOVIMMLoadStore | Check the actual base register. A dependency on store data alone is insufficient. |
| MOVIMMJump | Both indirect control forms retain their original target checks, halt and panic behavior. |
| IndexedLoadStore | Fused loads and experimental zero-offset stores also handle a shift preceding the sum. |
| MovAcc | No direct tied accumulator, field insert or accumulator-immediate operation. A multiply followed by addition remains two independently observable writes. |

The scheduling rules can require a single use or a tied destination.
The PVM preserves intermediate writes, so subsequent reads are legal.
A local single-use test on binary inputs does not establish global
liveness. The memory and control patterns check their specific base
operand separately.

## Earlier proposal

The [archived proposal][proposal] includes indexed loads, effective
addresses, clearing the upper word, global loads and immediate construction.
The mappings above apply. Its far-jump comment labels a load opcode.
Indirect jumps have their own explicit rule in the extended list.
The proposal also pairs consecutive doubleword loads or stores. Existing
`-Dpvm_fusion_load_pair` and `-Dpvm_fusion_store_pair` require a common
base and adjacent fields eight bytes apart. A first load cannot replace
the base. Unrelated accesses remain separate.

[general]: https://github.com/llvm/llvm-project/blob/e019e7d7e5bcc7280b54cfc90c5f24501b9f80d6/llvm/lib/Target/RISCV/RISCVMacroFusion.td
[extended]: https://github.com/llvm/llvm-project/blob/e019e7d7e5bcc7280b54cfc90c5f24501b9f80d6/llvm/lib/Target/RISCV/RISCVMacroFusionXQCI.td
[proposal]: https://reviews.llvm.org/D73643
