<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# PVM blob framing

Import `%Frame`, `@frame.decode` and `@frame.jump` from `<rx-pvm:frame>`.
Supply a live read-only byte slice containing exactly one blob. The returned
table, code and packed mask point into that slice. Keep its storage alive and
unchanged until the last use of the frame or any view copied from it.
Decoding returns `none` on a malformed frame. No allocation or cleanup is needed.

[Gray Paper v0.8.1 deblob](../vendor/graypaper/text/pvm.tex) combines framing
with validation. This module handles only the wire layout. The inclusive
[limits](../vendor/graypaper/text/definitions.tex) are 2²⁴ jump entries and
2²⁵ code bytes. The table width is a single byte from 0 through 4.
Both counts are canonical general naturals.

For example, `02 02 09 | 34 12 CD AB | 61 62 63 64 65 66 67 68 69 | 81 01`
has two 2-byte jumps, nine code bytes and nine mask bits. The separators are
for display. Jump ordinals 0 and 1 return 0x1234 and 0xABCD. Ordinal 2
returns `none`. Mask bits 0, 7 and 8 are set. Unused high bits must be zero.
This example makes no claim about valid instructions or jump targets.

- `00 00 00` frames empty code and an empty mask. No instruction counter can
  satisfy the paper's instruction predicate, so this cannot be executed.
- `02 00 01 00 01` has two implicit zero entries followed immediately by one
  code byte and its mask. Indexing uses the declared count even at width zero.
  [Ragnarök's GP-PVM-006 comparison](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md#gp-pvm-006-nonempty-zero-width-jump-tables-disappear-in-polkavm)
  reports that PolkaVM treats this table as empty. We retain the paper's
  count. Unlike [Ragnarök's owned program](https://github.com/jacogr/ragnarok/blob/master/src/pvm/program.nim),
  the frame borrows the original bytes and has no execution profile.

## Validating a program

Use `@program.validate(blob)` from `<rx-pvm:program>` to decode the frame and
check the whole instruction partition once. Only use a returned `%Program`
with the queries below. It contains a borrowed frame. Keep the original bytes
alive and unchanged for every copy and leave the program fields unchanged.
There is no retained pointer to a temporary reader or validation workspace.

- `@program.entry(program, pc)` checks the instruction predicate for invocation
  or resumption. It accepts a marked opcode inside a basic block.
- `@program.block(program, pc)` checks whether a jump can target that byte.
  Only entry zero and instructions immediately following terminators qualify.
- `@program.skip(program, pc)` returns the number of operand bytes before
  the next marked byte or the end of code. It returns `none` for invalid PCs.
  The paper caps skip at 24. A 25th clear bit makes the next required
  instruction unmarked and validation fails.

For `02 00 05 0A FF 01 02 00 15`, the marked instructions are ecalli at 0,
fallthrough at 2 and trap at 4. PC 2 is a valid resume point. Only 0 and 4
are legal jump targets. Both zero-width jump entries still denote 0.

The [pinned tables](../vendor/graypaper/text/pvm.tex) define 139 opcodes,
including 22 terminators. A final fallthrough or conditional branch satisfies
the terminator rule. Its missing successor fails the runtime jump check.
[GP-PVM-004](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md#gp-pvm-004-final-fallthrough-and-conditional-rejected-before-execution)
records PolkaVM rejecting these programs during preparation. This validator
follows the paper and leaves target checks to execution.

## Standalone tests

After `make setup`, run the PVM tests from the repository root.

```sh
build/xllc test tests/pvm -I rx-pvm=pvm -I rx-codecs=codecs -I lib=vendor/xllc-lib/lib
```
