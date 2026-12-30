<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# PVM interpreter

Use the interpreter for [Gray Paper v0.8.1](../vendor/graypaper/text/pvm.tex)
programs with caller-owned state. Choose the entry point by how much
control you need over execution.

| Input and task | Entry point | State to keep |
| --- | --- | --- |
| Standard image and argument bytes, one result | [`@invoke`](#argument-invocation) | Inputs, callback context, page pool and output buffer |
| Standard layout with custom execution | [`@standard.decode` and `@standard.init`](#standard-initialization) | Image inputs during setup, program bytes and installed pool during execution |
| Validated program with automatic host replies | [`@host.run`](#generic-host-calls) | Program storage, machine, RAM and callback context |
| Repeated execution of one validated program | [`@prepared.run` or `@host.prepared`](#prepared-programs) | Immutable program bytes, exclusive prepared storage and per-run inputs |
| Stop at each host request, fault or exit | [`@interpreter.run`](#interpretation) | Program storage, machine and RAM |
| Inspect one instruction and its successor PC | [`@interpreter.step`](#interpretation) | Program storage, machine and RAM |

## Run a raw program

From the repository root run `make setup`. Save this example as
`build/halt.xlls`. The two instruction bytes encode `jump_ind r0`. The
final byte marks PC 0. No mapped pages are needed for this program.

```xlls
&import <rx-pvm:program> { @program.validate }
&import <rx-pvm:machine> { %Machine, @machine.init, &Reason::Halt }
&import <rx-pvm:memory> { %Memory }
&import <rx-pvm:interpreter> { @interpreter.run }

&test "jump to the halt sentinel" {
    %program = &try @program.validate(&s"\00\00\02\32\00\01")
    ~machine: %Machine = @machine.init(0, 22)
    ~machine/regs[0] = 4294901760
    ~ram: %Memory = zeroinitializer
    %exit = @interpreter.run(%program, ~machine, ~ram)
    &try icmp eq i8 %exit/reason, &Reason::Halt
    &try icmp eq i64 %exit/gas, 0
}
```

```sh
tools/native-xllc test build/halt.xlls -O3
```

The example imports individual symbols. The compiler resolves
`<rx-pvm:program>` to `pvm/program.xlls`.
An `&try` in a test requires the operation to succeed.
Production callers should handle absent values, local failures and guest
exits separately.

## Implementation and evidence

The 13 operand formats cover 139 instructions. The three execution rows
below partition them by effect. Each row links to local deterministic tests.

| Rule or decimal opcode range | Implementation | Evidence |
| --- | --- | --- |
| Framing, validation, targets and skip | [frame](frame.xlls), [program](program.xlls) | [wire bounds](../tests/pvm/frame.xlls), [partition](../tests/pvm/program.xlls) |
| Operand formats | [instruction](instruction.xlls) | [field vectors](../tests/pvm/instruction.xlls) |
| Control and host, 0–2, 10, 40, 50, 80–90, 170–175, 180 | [control](control.xlls) | [24 opcodes](../tests/pvm/control.xlls) |
| Registers, 20, 51, 100–110, 131–161, 190–230 | [registers](registers.xlls) | [85 opcodes](../tests/pvm/registers.xlls) |
| Loads and stores, 30–33, 52–62, 70–73, 120–130 | [scalar](scalar.xlls), [memory](memory.xlls) | [30 opcodes](../tests/pvm/scalar.xlls), [permissions](../tests/pvm/memory.xlls) |
| Instruction cost and block schedule | [cost](cost.xlls), [gas](gas.xlls) | [resource masks](../tests/pvm/cost.xlls), [cycles](../tests/pvm/gas.xlls) |
| Psi and single steps | [machine](machine.xlls), [interpreter](interpreter.xlls) | [exits](../tests/pvm/machine.xlls), [charging and retries](../tests/pvm/interpreter.xlls) |
| Generic host | [host](host.xlls) | [replies](../tests/pvm/host.xlls) |
| Standard Y and Psi_M | [standard](standard.xlls), [invoke](invoke.xlls) | [layout](../tests/pvm/standard.xlls), [output](../tests/pvm/invoke.xlls) |

## PVM blob framing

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

Run `make check` for the full ordinary suite at both optimization levels.
After `make setup`, these commands run just the PVM tests from the repository root.
The launcher forwards `-march=x86-64-v3 -mtune=generic` on x86-64.
The CPU and operating system must support v3. Linux ARM64 requires [Armv8.2-A with SHA3 and SHA-512](../docs/development.md).

```sh
tools/native-xllc test tests/pvm -O0
tools/native-xllc test tests/pvm -O3
```

## Operand decoding

Call `@instruction.decode(program, pc)` from `<rx-pvm:instruction>` at a valid
entry PC. An invalid PC returns `none`. The resulting `%Instruction` contains
only copied values. Its `op` and `skip` identify the opcode and operand span.
Fields `a`, `b` and `d` hold register indices saturated at 12. Fields `lx`
and `ly` count encoded octets for `x` and `y`. Unused fields are zero.

The [literal tests](../tests/pvm/instruction.xlls) cover all 13 tables.
`@opcode.format` identifies each by its first opcode and returns 255 for
reserved bytes. In the table, low and high refer to the first descriptor's
nibbles. Short fields are sign-extended to 64 bits. Relative fields include
the current byte PC and retain negative destinations until target checking.

| Decimal opcodes | Registers | X | Y |
| --- | --- | --- | --- |
| 0–2 | | | |
| 10 | | short | |
| 20 | A low | eight bytes | |
| 30–33 | | width from bits 0–2 | remaining short |
| 40 | | relative | |
| 50–62 | A low | short | |
| 70–73 | A low | width from bits 4–6 | remaining short |
| 80–90 | A low | width from bits 4–6 | remaining relative |
| 100–110 | D low, A high | | |
| 120–161 | A low, B high | short | |
| 170–175 | A low, B high | relative | |
| 180 | A low, B high | width from second byte bits 0–2 | remaining short |
| 190–230 | A low, B high, D low in second byte | | |

Short widths saturate at four. Remaining widths subtract descriptor and X
bytes from skip with a floor of zero. Descriptor reads, descriptor-selected X
and eight-byte X can cross into subsequent instructions. Only the end of the
whole code slice supplies zeros, as in the [paper](../vendor/graypaper/text/pvm.tex)
and [Ragnarök's operand reader](https://github.com/jacogr/ragnarok/blob/master/src/pvm/program.nim).
For example, code `14 01 FF` with mask `03` decodes at PC 0 as register 1
and X = 255. The marked fallthrough byte doubles as the register descriptor.

For three-register instructions, [v0.8.1](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/pvm.tex#L640)
takes the low nibble of the destination byte before saturation. In
`00 00 04 BE 10 10 00 09`, A and D both select r0 and B selects r1.
This agrees with PolkaVM and Ragnarök's JAM profile. The older v0.8.0
raw profile saturated the whole destination byte to r12, as documented
in [GP-PVM-009](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md#gp-pvm-009-three-register-destination-byte-high-bits).

## Machine state and exits

`@machine.init(pc, gas)` in `<rx-pvm:machine>` starts with 13 zeroed 64-bit
registers and an uncharged block. PC counts code bytes. Initialization accepts
any PC so the invocation layer can handle invalid entries. Gas uses the full
unsigned 64-bit domain in [definitions.tex](../vendor/graypaper/text/definitions.tex).
[GP-PVM-010](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md#gp-pvm-010-positive-gas-domain-and-signed-host-aware-output)
records the signed PolkaVM API limit. This interface preserves the upper half
of the range, including across host suspension.

The caller owns the mutable `%Machine`. Copying it duplicates the registers,
PC, gas and charged flag. RAM is a separate exclusive mutable argument and
requires separate storage for independent runs. Machines may share an
unchanged validated program while its backing bytes are live.

`@step.result(reason, detail)` describes one step. The machine retains the
updated scalar state. `@machine.finish` applies the outer invocation rules
to that state and returns an optional `%Invocation` snapshot of reason,
detail, PC, gas and charged flag. Gas and registers are preserved throughout
this conversion. Use the interrupting PC for resumable results.

| Step reason | Detail | Invocation result |
| --- | --- | --- |
| Continue | zero | None, continue stepping |
| Halt or Panic | zero | Same reason, PC zero and charged false |
| OutOfGas | zero | Retry PC and the step's uncharged state |
| Fault | page base | Retry PC and charge status |
| Host | host index | Calling PC and charge status before the host reply |

Execution returns a guest outcome directly. Standard initialization and
argument invocation can also report local storage or gas validation
failures through their error channel.

## Sparse guest memory

`<rx-pvm:memory>` uses an exclusive caller-supplied slice of `%Page` slots.
`@memory.init` starts with no mappings. Keep the slots live and disjoint
from the machine, program, memory descriptor and load output. Copying a
`%Memory` descriptor aliases the slots. Use one mutable descriptor per pool.

`@memory.map` takes an aligned 32-bit byte address and a permission.
`Write` permits reads and writes, `Read` permits reads alone, and `Absent`
denies both. The low 64 KiB cannot be mapped. First use clears a 4096-byte
page. Changing access preserves bytes and retains the slot, even while
inaccessible. Capacity exhaustion and invalid mapping requests return local
`%MapError` failures.

`@memory.init.image` borrows a sorted table of distinct `%ImagePage` entries
and reserves one private slot per entry. Keep the table and pool exclusive
and the 4096-byte sources immutable, live and disjoint from writable memory
until the last use of the descriptor. Only the original keys can be remapped.
The first successful scalar access or host write copies the page. Capture
can read untouched source bytes directly. Reinitialize for each new image,
even when the source addresses stay the same.

### Page index

Scalar accesses compare the full page base against up to two hints.
On a hit, the same borrowed page supplies the live permission and the
unaligned little-endian field. Only a crossing needs a temporary buffer.
It checks both pages before copying either span and retains the pair in
guest order. A failed load leaves the destination unchanged.

Image validation records the first four runs of consecutive page bases.
A gap starts a new run. Each record stores the base, byte length and first
slot as three 32-bit fields. After both hints miss, a single-page image
access can use the offset within a run to locate its slot. Permissions
remain independent for every page, including after remapping. A permitted
access materializes the page before installing its hint.

For other single-page misses, a 16-entry cache of evicted slots uses the
low four bits of the page number. Each entry holds the full 32-bit page
base and a 32-bit index of a materialized slot. A hit checks the current
slot permission. A miss searches the full sorted image, including any
additional runs, or follows the ordinary tree below. Only successful
fills through this path cache the older hint. Crossings still preflight
both pages together.

The four records occupy 48 bytes. The descriptor also holds an optional
pointer to standard regions, bringing it to 248 bytes on 64-bit targets.
Both page constructors clear that pointer, hints, evicted slots and runs.

The [compiled guest bridge](../verification/pvm/guest.xlls) uses a separate
[standard region descriptor](regions.xlls). It supplies disjoint page-aligned
RO, RW and stack ranges separated by guards. Reset borrows immutable module
data and a disjoint mutable buffer large enough for RW and stack. Both stay
live through the last capture. Writes initialize a growing RW prefix or
stack suffix. RW grows to the next page boundary. Following
[PolkaVM stack growth](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L490-L540),
a stack write makes a power-of-two suffix resident, at least one page
and capped at the mapped stack size. The caller's fixed buffer keeps the
previous suffix in place. Only newly resident bytes need zeroing.
Reads of untouched bytes use the original data and zero padding.
Memory operations check the complete field, including accesses
that span an internal page boundary. Page remapping is invalid in this mode.
The public Gray Paper program initializer continues to use ordinary pages.

**Raw field migration.** The `%Region` field `lo` was an offset from
`base`. Its replacement `residentBase` is an absolute 64-bit guest address.
Use `residentBase - base` for the previous offset. The exclusive upper
offset `hi` is unchanged. Callers still supply `base`, `size` and `source`.
Call `@regions.reset` to initialize residency. Reset sets the stack
threshold to the mapped end and the RO and RW thresholds to their bases.

Scalar instructions carry their selected field width through the checked
memory operation. Direct accesses check the resident stack base first,
then RW and, for loads, RO. An empty resident suffix may start at 2³², so this
comparison uses a wide address. A complete field inside the RO source,
resident RW prefix or resident stack suffix uses the same unaligned
little-endian transfer as a single page. Padding, partial residency, growth and region
edges use the general checked region routines. A partial writable field
goes directly to checked completion without consulting RO.
Prepared handlers share address, payload, width and extension rules with
the checked interpreter. They widen the unsigned register indices from
the argument words before reading the machine. Following PolkaVM's
[standard scalar handlers](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L771-L825),
a direct transfer returns the next handler index. On a miss a separate
routine completes the transfer and returns that index or reports the
interrupt at the causing PC. A failed load preserves its destination even
when that register also supplied the address.

Each slot stores two 32-bit child indices alongside its payload. Empty
initialization sets the used count to zero without clearing the pool.
Slot zero becomes the root. A zero child means no link. Mapping checks
the whole address at each slot, descending by one bit of the 20-bit page
number from least to most significant. The root plus at most 20 descendants
bounds each lookup or insertion at 21 comparisons. An insertion initializes
its slot after checking capacity and before linking it. No page data moves.

Each scalar needs at most two tree searches, in access order.
The [shared-prefix test](../tests/pvm/memory.xlls) constructs the full
21-slot path and checks every link after remapping and failed insertion.

On Apple silicon the measured slot stride grew from 4112 to 4120 bytes.
A local counter at the full-key comparison gave these probe counts before
and after indexing. Pages were mapped consecutively from 0x10000. The
eight-byte load started at the final page base and the eight-byte store
started four bytes before it.

| Pages | Map all | Load | Store |
| ---: | ---: | ---: | ---: |
| 16 | 120 → 38 | 128 → 5 | 124 → 9 |
| 256 | 32640 → 1546 | 2048 → 9 | 2044 → 17 |

`@memory.load` and `@memory.store` accept unaligned addresses. Widths other
than 1, 2, 4 and 8 return `none`. For supported widths a `Continue` step
indicates success. Loads zero-extend little-endian bytes and stores take
the low bytes of the value. Failure leaves the output and memory untouched.
The [memory definition](../vendor/graypaper/text/overview.tex) gives each
page one permission. The [single-step rule](../vendor/graypaper/text/pvm.tex)
checks all requested bytes before committing an effect.

### How memory exceptions are ordered

We interpret the minimum in the v0.8.1 equation as the first inaccessible
byte in unreduced access order, then reduce its address modulo 2³². The prose
could instead give a protected low byte priority anywhere in the span.
For a two-byte access at 0xffffffff the [tests](../tests/pvm/memory.xlls)
distinguish the following outcomes.

| Final page | Load | Store |
| --- | --- | --- |
| Missing | Fault 0xfffff000 | Fault 0xfffff000 |
| Read-only | Panic at wrapped zero | Fault 0xfffff000 |
| Writable | Panic at wrapped zero | Panic at wrapped zero |

[Ragnarök's PolkaVM comparisons](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md)
document three relevant differences. GP-PVM-001 reports a trap on a wrapping
store to a present read-only final page. GP-PVM-002 reports a trap even for
a single mapped final byte because the exclusive end overflows. Here a
one-byte access at 0xffffffff succeeds with sufficient permission.
GP-PVM-008 reports a missing second page taking priority over a read-only
first page. Here a two-byte store at 0x10fff with that layout faults at
0x10000 and leaves both bytes unchanged.

## Instruction costs

`@cost.at(program, pc)` from `<rx-pvm:cost>` returns a `%Cost` for one marked
instruction or `none` for an invalid PC. It uses no mutable machine state.
`cycles` is execution latency and `slots` is the decode budget required.
`units` counts ALU, load, store, multiply and divide units. A whole-block
scheduler uses these fields to compute the gas charge.

Bit *n* in `reads` or `writes` denotes register *n*. Conditional moves read
their destinations. Host calls have empty masks. Register shifts and rotates
only discount decode slots when A aliases D. The general overlap rule
considers all sources. The [fixed table checks](../tests/pvm/cost.xlls)
use the [pinned instruction equations and cost tables](../vendor/graypaper/text/pvm.tex)
for all 139 opcodes with distinct and aliased register descriptors.

A conditional branch costs one cycle if either successor byte is trap or
unlikely, otherwise 20. Pricing inspects even unmarked bytes. The paper
defines a zero suffix beyond code and leaves negative indices unspecified.
For [GP-PVM-003](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md#gp-pvm-003-branch-gas-for-a-negative-target)
we treat a negative target as a missing byte for pricing, giving latency 1.
This local interpretation agrees with the reported PolkaVM prediction hit.
The target stays signed and must still pass the execution-time jump check.

## Whole-block gas

`@gas.block(program, start)` from `<rx-pvm:gas>` requires a basic-block
start and returns `none` for any other PC. It includes the first terminator
and runs the [pinned pipeline](../vendor/graypaper/text/pvm.tex) to retirement.
`%BlockGas` exposes the elapsed cycles and the charge `max(cycles - 3, 1)`.
No machine gas is deducted by this query.

The opt-in `-Dpvm_gas_push` build requests inlining at the two calls
to `@gas.push` in standalone pricing and prepared block decoding.
Both paths use the same scheduler and original instruction. Pipeline
advancement and the charge calculation stay unchanged. The
[manual gas comparison](../verification/pvm/PERFORMANCE.md#preparation-and-dispatch-comparisons)
selects this flag only for the candidate.

Each cycle decodes up to four slots before issuing the oldest eligible
instructions, up to five starts. The initial units are four each for ALU,
load and store and one each for multiply and divide. A move redirects the
producer of its source without adding a buffer entry. Other instructions
capture dependencies before replacing writers. The 32-entry circular buffer retires only a finished
prefix. Each register records its latest producer sequence number. Numbers
below the head have retired. Dependencies refer to physical slots and
issue scans oldest first, so a reused slot cannot block an older consumer.
During issue, available units can only decrease and remaining latencies
stay constant, so a skipped candidate cannot become ready in that scan.

For a trap, tick 1 makes it eligible. Ticks 2 and 3 consume its latency.
Tick 4 marks it finished and tick 5 retires it. The price is two gas.
[Scheduler tests](../tests/pvm/gas.xlls) compare both counters with the
fixed mixed-resource witnesses in
[Ragnarök's saturatedPipeline](https://github.com/jacogr/ragnarok/blob/master/tests/unit/codec/test_pvm_gas.nim).
The longest local example repeats the ten-instruction group 33 times then
traps, taking 2019 cycles and 2016 gas. These fixed comparisons do not run
the external reference suite during PR checks.

## Register mutations

`@registers.apply(machine, instruction)` in `<rx-pvm:registers>` takes a
decoded instruction and an exclusive machine reference. It returns true
for the 85 register-only opcodes below. Other families return false without
mutation. The caller handles the byte PC, charging and control flow.

| Opcodes | Count | Mutation |
| --- | ---: | --- |
| 20, 51 | 2 | Load X into A |
| 100–110 | 11 | Move, count bits, extend or reverse A into D |
| 131–161 | 31 | Compute from B and X into A, retaining old A for conditional moves |
| 190–230 | 41 | Compute from A and B into D, retaining old D for conditional moves |

Sources are read before any write. Word arithmetic truncates to 32 bits and
sign-extends the result. Shifts mask their counts and rotations use LLVM
funnel shifts. Leading and trailing zero counts return the width for zero.
High multiplies extend both operands according to signedness before taking
the upper half of the 128-bit product.

The [fixed vectors](../tests/pvm/registers.xlls) include zero divisors and
signed minima. The [Ragnarök reference](https://github.com/jacogr/ragnarok/blob/master/src/pvm/internal/register_ops.nim)
uses unsigned magnitudes for signed division. Here explicit guards precede
64-bit division and remainder. Widening 32-bit operands makes the signed
overflow case representable until the final truncation. Both approaches
give the [paper's results](../vendor/graypaper/text/pvm.tex).

## Control flow

Pass the instruction decoded at the current byte PC to `@control.apply`
from `<rx-pvm:control>`. It handles opcodes 0–2, 10, 40, 50, 80–90, 170–175
and 180. Other families return `none`. Gas and charged state are unchanged.
Save the causing PC before stepping. The [paper](../vendor/graypaper/text/pvm.tex)
distinguishes the step PC from the outer invocation PC.

- Trap and ecalli advance the single-step PC by one plus skip. At the outer
  boundary panic resets the PC to zero and host suspension reports the
  causing PC. PolkaVM's trap API reports the causing instruction directly.
- A jump to an invalid block panics at the causing PC. Conditional transfers
  check both target and fallthrough even when the predicate is false.
- Dynamic addresses reduce to 32 bits. Address 0xffff0000 halts at the
  causing PC. Otherwise an even nonzero address selects ordinal
  `address / 2 - 1`. Its entry must name a block start.
- Both load-and-jump forms write X even on panic or halt. An aliased base
  uses its original value, matching the
  [Ragnarök control witnesses](https://github.com/jacogr/ragnarok/blob/master/spec/pvm-load-jump-reference.md).

## Scalar memory instructions

`@scalar.apply(ram, machine, instruction)` from `<rx-pvm:scalar>` takes a
decoded instruction and exclusive RAM and machine references. The step
driver handles gas and PC advancement. Unsupported families return `none`.

| Opcodes | Effective address | Data |
| --- | --- | --- |
| 30–33 | X | Store Y |
| 52–58 | X | Load into A |
| 59–62 | X | Store A |
| 70–73 | A + X | Store Y |
| 120–123 | B + X | Store A |
| 124–130 | B + X | Load into A |

The [scalar tests](../tests/pvm/scalar.xlls) exercise every row and replay
GP-PVM-001, 002 and 008 through decoded blobs. Address calculation uses the
original registers. After permission checks, short loads extend to 64 bits
according to signedness and stores write the low bytes only. A failed
transfer leaves the destination and all RAM unchanged.

## Interpretation

`<rx-pvm:interpreter>` composes the three instruction families. The
[dispatch test](../tests/pvm/interpreter.xlls) runs all 139 defined
opcodes with a following trap. This accounts for 85 register mutations,
30 memory operations and 24 control, host and marker instructions.

- `@interpreter.step(program, machine, ram)` attempts one instruction and
  exposes the single-step PC. An invalid entry panics before charging.
  The paper's step signature omits out-of-gas, but its explicit transition
  and outer invocation require it, so the step can report it.
- `@interpreter.run(program, machine, ram)` returns a `%Invocation` at
  the next guest interrupt. Pass exclusive references for machine and RAM.
- An uncharged entry pays for the whole containing block, even at an
  interior instruction. A successful terminator clears the flag, including
  a self-jump. Insufficient gas leaves the balance unchanged. Add gas and
  retry at the same PC. A fault after charging retains the charge. Repair
  the page and retry without advancing the PC.
- Host suspension returns the causing PC. Process the host reply before
  continuing. Halt and panic reset PC and charge status at this boundary.

Each `@interpreter.run` or `@host.run` call starts with 16 empty decoded
instruction slots. The low four PC bits select a slot. Hits require a
valid bit and the full 64-bit PC, including at zero. Each slot contains
an 8-byte PC, an 8-byte gas price and a 48-byte instruction on 64-bit
targets. A successful decode replaces a colliding slot and clears its
price. An invalid PC panics before charging.

The first uncharged entry at a PC records its containing block's price.
Zero means no price yet. A two-entry FIFO keyed by exact block start plus
one can supply the price after a slot collision. Otherwise the runner
finds the start and calls `@gas.block`. Every uncharged entry still checks
and debits gas. Paid continuations depend only on the machine's charged
flag. Execution reads live registers and RAM at execution time.

The local tables take 1,064 bytes including one validity word and the
32-byte FIFO. They survive host callbacks and expire on return, including
faults. Standalone `@instruction.decode` and
`@interpreter.step` always decode directly.

Pricing a long block visits
the entire block before the first instruction executes. Entering an
uncharged interior PC also scans backward to the block start. To bound
work for a caller, consider the size of the accepted program, page pool,
output buffer and callback work alongside the guest gas balance.

## Prepared programs

For repeated calls, allocate one `%Prepared` from `<rx-pvm:interpreter>`
on the heap or in static storage. Pass it by exclusive reference. Call
`@prepared.init(owner, program)` with a validated program before first use
and after every replacement, even when reusing the same wire address.
Keep the borrowed bytes live and immutable through the last run for that
binding. Treat the fields as private. Concurrent or reentrant calls need
separate owners.

Use `@prepared.run(owner, machine, ram)` from `<rx-pvm:interpreter>` to
stop at each host request. For automatic replies, use
`@host.prepared(owner, machine, ram, callback, context)` from
`<rx-pvm:host>`. Both use the prepared interpreter. Only
program data, decoded instructions, prices and handler pointers survive
in the owner. Supply fresh machine state and RAM for a new
invocation, or retain them to resume a suspended one.

The prepared interpreter follows the pinned PolkaVM
[flat map](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/utils.rs#L26-L96)
and [offset encoding](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L1843-L1876).
The exact PC map needs one 32-bit word per code byte plus a reserved
end word. The owner provides 524,288 words inline, enough for up to
524,287 code bytes. Larger programs use checked execution unless the
caller supplies a workspace. The maximum code length of 2²⁵ requires
128 MiB plus four bytes for the map alone.

`@prepared.init.with_map(owner, program, words)` always binds the new
validated program and returns true if it accepted the external
`%Slice(i32)`. A missing or short slice returns false and selects the
same policy as `@prepared.init`. Keep the accepted prefix of
`program/frame/code/len + 1` aligned writable words live and exclusive
until rebind or retirement. Keep it disjoint from the owner, program,
machine, memory and callback buffers. The component never allocates or
frees the slice. The owner stores no pointers into itself.

Binding resets the arena cursor and two-entry price FIFO.
By default the first complete block clears exactly the active map prefix
before publication. The experimental `-Dpvm_lazy_map` build clears the
reserved end word and resets one flag per active chunk at that point.
Each complete block clears any untouched chunks it spans before publishing
its offsets. An untouched chunk may contain stale words. Lookups treat it
as empty until cleared. Each chunk holds 1,024 words, except that the
last of the 1,024 flags covers the entire remaining prefix of larger
external loans, starting at PC 1,047,552.

A zero word means absent. Subtract one from a nonzero word
to recover the legal jump bit (bit 31) and stable index (bits 0–30).
A block start names its debit handler. An interior PC names the next
operation at or after that PC.
Arbitrary entry accepts either kind. A paid retry at a block start skips
the debit. Jumps and fallthrough require a legal start. The interpreter
checks caller PCs at full width before indexing and rejects the end word.

The owner holds 131,071 slots in parallel arrays of typed handlers,
16-byte operands and 12-byte metadata records. Metadata holds the
sequential and current byte PCs and the block charge index.
Each argument record follows the four unsigned 32-bit words of
PolkaVM's `Args` at `acff91f`. Unused words are zero. Arithmetic puts the
destination first. A wide literal follows it with low and high words.
Charges, host calls, memory accesses and indirect jumps start with the
causing PC. A paired indirect jump packs the destination and base into
the low and high nibbles of the second word, followed by value and offset.
Checked controls decode again at their saved PC to preserve full-width
unchecked destinations.

Each successful fill selects a typed handler. Direct jumps, static
load-and-jump and explicit fallthrough can use a checked destination.
Conditional branches require both destinations to be legal block starts.
Invalid static transfers retain the ordinary control checks. Register and
branch handlers specialize the same equations as the single-step
implementation. All 11 unary, 31 immediate and 41 three-register operations
select a constant opcode at fill time. Conditional moves test the live
condition first. A false condition leaves the destination untouched.
A true condition copies the sign-extended immediate or reads the source
register before writing, even when the destination aliases an input.
All 30 scalar loads and stores select their width, signedness and operand
form and memory mode at fill time. The owner remembers one mode bit.
Before prepared execution the frame borrows the current region pointer
from the caller's RAM descriptor. Scalar handlers read the live bounds
and storage through that pointer. Growth stays visible to the caller.
The borrow ends before each callback. On re-entry the frame takes a fresh
pointer even when the memory mode stays the same. Checked fallback uses
the caller's RAM descriptor directly.
A switch between dynamic pages and standard regions scans the published
slots once, reads opcodes from immutable code at saved operation PCs
and replaces only scalar handlers. A new descriptor in the
same mode needs no scan. No RAM pointer survives in the owner.

The prepared and decoded paths share the address and
payload equations. Both immediate store forms reconstruct the signed
payload from the compact operand when prepared. Each access still checks
memory permissions. Indirect accesses read the live base before writing
the destination, including when both registers are the same.

Project builds omit the fusion pass and all combined handlers by default.
Use `make check PVM_FUSION=1` to exercise the five prepared instruction
patterns enabled by `-Dpvm_fusion`. The checked interpreter and single-step API
execute the original instructions in both builds.

With fusion enabled, preparation scans each unpublished block from the left.
At each start it takes the longest match and skips the consumed slots.
Only the first handler is replaced. Interior entries, gas charges and
arena sizes stay intact. An omitted marker breaks adjacency. Arithmetic
and a following branch retain separate handlers.

A post-increment store combines an indirect register store of 1, 2, 4
or 8 bytes with an adjacent full-width immediate add of that byte count
to the same base register. The store uses the original source and signed
displacement even when the source aliases the base. Only a successful
store advances the original 64-bit pointer. A fault leaves the base
unchanged for retry at the paid store PC. Entering the add directly
updates the live pointer without touching memory. A backend change
rebinds the combined handler for the same width.

With `-Dpvm_fusion`, the opt-in `-Dpvm_fusion_post_rw` handler writes
directly when the whole field lies in the resident prefix of the
standard writable data region. Cold data, stack writes and invalid
addresses use the original checked store path. Dynamic pages keep
their existing handler. With `-Dpvm_fusion_store_stride`, both paths
apply the signed immediate after success, including zero and negative
steps. The [manual post-rw comparison](../verification/pvm/PERFORMANCE.md#preparation-and-dispatch-comparisons)
changes only the resident store path.

[CORE-V CV32E40P, Table 23](https://docs.openhwgroup.org/projects/cv32e40p-user-manual/en/latest/instruction_set_extensions.html)
describes post-increment stores. The PVM rule adapts the post-increment
load in [Singh et al., MICRO 2022, Table I](https://webs.um.es/aros/papers/pdfs/ssingh-micro22.pdf#page=3)
to stores, including 64-bit fields. A following store remains eligible
for the separate experimental store pair.

The [LLVM RISC-V bit extraction rule](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/RISCV/RISCVMacroFusion.td)
inspired the immediate left shift followed by a logical or arithmetic
right shift. Both shifts must use the same width, and the second must
read and overwrite the first destination. The raw counts must satisfy
`0 <= left <= right < width`. Equal counts cover zero and sign extension.
Word results are sign-extended to 64 bits, even for a logical shift by
zero. Other counts use the ordinary masked shifts.

The first extraction record keeps the destination in `a0`, source in
`a1` and left count in `a2`. Preparation copies the right count into
`a3`. The second record and handler remain unchanged for direct entry
with the live register value. A right shift cannot also be a register
addition, so this match leaves the address patterns below available.

An immediate left shift feeding either operand of a register addition
forms an address calculation. Both widths are independent. A word
shift sign extends before a full add. If both inputs alias the shift
destination, both read the newly written value. Entry at the add reads
the live registers without executing the shift.

A register add feeding the base of an indirect load can form an indexed
load. Both add widths, all seven load forms and every signed offset are
eligible. The handler commits the sum before calling the original load
handler through its prepared pointer. This
retains one internal indirect call while saving an outer dispatch on
completion. The load uses its own PC and memory backend. A fault leaves
the sum visible, even when the load destination aliases the base.
Resumption enters the load with live registers and the block already
paid. No match crosses a marker, host call or control transfer.

An immediate left shift feeding a register add can extend to a scaled
load when the next instruction loads through the sum. Preparation takes
the longest legal match at the current start. A shorter pair remains
when the load is independent or separated by a marker. An earlier pair
still takes priority over an overlapping match starting later.

A scaled load commits the shift and sum in order. Entry at the add
skips the shift. Entry at the load skips both arithmetic operations.
A fault at the load keeps all preceding writes. The load uses the same prepared handler as an
indexed load. Completing the triple saves one additional outer dispatch
over the address pair.

On a miss, prepare the containing basic block from its first instruction
through its terminator. A host call stays in that block. Publish the
map entries only after the whole block fits. Interior entry starts
at the requested instruction, preserving the caller's charge state.
If the map is unavailable or the block exceeds the remaining capacity,
the ordinary interpreter continues with the same machine, RAM and prices
through all remaining host replies. A fresh invocation can
still use that space for a smaller block.

Unresolved static handlers store byte PCs until first execution.
A conditional stores the left register, right register or
signed immediate, taken PC and fallthrough PC. By default, the first resolution
[prepares both destinations in order](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L3265-L3289).
Equal PCs share a charge. Once both fit, the handler replaces both PCs
with charge indices, installs the resolved predicate and returns its
own slot. Resolving a branch does not charge it again. A guest self-loop
always targets a separate charge.

If either block cannot fit, the predicate still selects a byte PC.
The handler retains both byte PCs and skips further two-arm resolution
until rebind resets the arena. Subsequent visits
fetch only the chosen successor. Any complete block remains available.

With `-Dpvm_lazy_branch`, preparation still validates both destinations.
On first execution the predicate selects one byte PC to resolve. If the
PCs are equal, one lookup links both arms. Otherwise a handler specific
to the predicate and linked arm records which operand is a charge index.
The other operand remains a byte PC, even if its value equals that index.
The first change of direction links the remaining arm and installs the
ordinary resolved handler. No extra storage is required.

A capacity miss leaves the current handler and both operands intact.
Execution resumes at the selected byte PC through ordinary entry. Each
successful link dispatches straight to the successor charge. If gas runs
out there, retry starts at that unpaid successor. The option is independent
of offset map initialization and fusion.

After both arms are linked, each of the 16 resolved predicates dispatches
the taken slot inline and tail-calls a shared dispatcher for fallthrough.
The inline arm is fixed, regardless of which arm ran first. Both paths
read live operands and reach the original successor charge. The
[manual comparisons](../verification/pvm/PERFORMANCE.md#preparation-and-dispatch-comparisons)
use directional dispatch in both builds.

[Direct jumps and explicit fallthrough](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L4779-L4858)
start with source and destination PCs. If the destination charge is
adjacent in the arena, the resolved handler advances one slot. Otherwise
it reads the charge index from the first word. A paired static jump
writes once before resolution and returns the charge directly. Later
visits read the register, value and charge index from the patched record.
Rebinding discards all handlers and their arguments.

Both indirect handlers follow the pinned PolkaVM
[indirect jump path](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L2547-L2578).
Each computes the wrapped address from the live register before any
accompanying write. The write survives halt or panic. The return sentinel
halts immediately. Other addresses must be nonzero and even. The handler
reads entry `address / 2 - 1` from the program jump table on every transfer.
A declared zero-width entry supplies PC zero under the Gray Paper rules.

The handler resolves the target through
the same exact PC map as a static jump and returns the debit index directly.
An interior PC, invalid ordinal or malformed address panics at the source.
A full arena leaves a legal destination unpaid so checked execution can
continue there.

Each continuing handler dispatches its successor through an LLVM
`musttail` call. Both sides pass the invocation frame, slot index and
the base pointers of the operand and handler arrays. These arrays stay
in the same owner throughout dispatch. A branch can replace its own
operands and handler and retry the same index, so dispatch reads the
current slot on each lookup. The published length stays in the frame
and reflects newly prepared blocks.

The stack stays bounded even if the compiler keeps the helper out of line.
At `-O3` the helper can inline, giving each handler its own
indirect branch. An interrupt still returns to the invocation loop.
An unpublished destination is a byte PC and must go through ordinary
entry before another handler can run.

By default, dispatch checks the published length before lookup because transfers can
publish more blocks. Both fused and unfused builds report faults at the
causing instruction and use the same tail calls.

The opt-in `-Dpvm_direct_next` build skips the length check after a
successful block debit, a standalone literal, a unary operation or an
ordinary binary operation. Preparation publishes only complete blocks.
A debit always precedes the first operation, and each of these
nonterminating operations has a successor before or at the terminator.
Conditional moves, memory accesses, combined handlers, transfers,
interrupts and external entry retain their checks. Both paths use the
same handler lookup for dispatch counting. The
[manual direct-next comparison](../verification/pvm/PERFORMANCE.md#preparation-and-dispatch-comparisons)
runs both arms without fusion.

With `-Dpvm_dynamic_tail`, the 30 standalone dynamic scalar handlers
check both page hints and live permissions. Only a permitted single-page
hit can finish in the entry handler. On a miss, denial, protected address
or crossing, a tail call passes the original instruction position to the
checked handler. It resolves faults at the causing byte PC and preflights
both pages before a crossing store. The retry stays in the paid block.
This build also inlines the crossing helpers to specialize by width.
The default keeps the crossing helpers out of line and uses the checked
handler directly.

Prepared runs copy the caller's machine into the invocation frame at entry
and copy it back on every exit, including a fault.
These two copies cover all registers, PC, gas and the charged flag.
Callbacks and checked fallback use the same live state throughout the run.
Plain `@host.run` operates directly on the caller's machine.

Each prepared block starts with a charge handler that holds the block
price and advances one slot to the first operation. A fresh interior
entry pays the same price before dispatching directly to the requested
operation, skipping the prefix. A failed charge reports the requested
PC, including on an interior entry. Paid
retries go straight to the operation.

Prepared entry reads the incoming retry flag before marking the dispatch
paid. No guest operation or callback runs until the required debit succeeds.
A successful debit subtracts gas and leaves the flag alone. A failed one
clears it without changing the balance. Hosts and faults retain payment.
A transfer to a block that cannot fit leaves the
destination unpaid. Halt and panic clear the flag at the invocation boundary.

The prepared handler argument and result use the same unsigned 32-bit
target as the ordinary call path in the pinned PolkaVM interpreter.
Values below 131,071 index the arena. The all-ones value (0xffffffff)
returns the interrupt recorded in the frame. Public PCs and gas remain
64-bit.

### Experimental prepared handlers

The following flags are off by default. Each requires `-Dpvm_fusion`.
They can be combined with each other and with either memory pair below.
Preparation selects handlers once per block. Switching memory backends
rebinds the memory handlers, including the original suffix instructions.

| Extra define | Eligible instructions |
| --- | --- |
| `-Dpvm_fusion_wide_mul` | High product (signed, unsigned or mixed) then low 64-bit product of the same ordered inputs. The high result must preserve both inputs. |
| `-Dpvm_fusion_div_rem` | Division then remainder with identical width, signedness and ordered inputs. The quotient must preserve both inputs. |
| `-Dpvm_fusion_forward` | An address calculation or scaled load where the add reads the shift result exactly once and overwrites it. |
| `-Dpvm_fusion_load_post` | An indirect load leaving its base intact, then a full-width immediate add reading and writing that base. |
| `-Dpvm_fusion_add_load` | A full-width immediate add followed by an indirect load through the sum. |
| `-Dpvm_fusion_logic` | Two AND, XOR or OR instructions, each register or immediate, where exactly one source of the second reads the first result. |

The earliest eligible start takes priority. For example, in an immediate
add, dependent load and base update, the add and load combine first.
With only the post-increment experiment enabled, the load and update
can combine instead. A preceding scaled or indexed match can likewise
claim a load before a post-increment or memory pair. All interior PCs
retain their original handlers and block pricing.

Forwarding specializes the existing address rules. It keeps both width
conversions and publishes just the sum, including before a faulting
scaled load. Dispatch width stays the same.

The post-increment load adapts [Singh et al., Table I](https://doi.org/10.1109/MICRO56248.2022.00026)
and [CORE-V post-increment loads](https://docs.openhwgroup.org/projects/cv32e40p-user-manual/en/latest/instruction_set_extensions.html).
The signed stride is independent of the load displacement and width.
A failed load leaves the pointer unchanged. For an add followed by a
load, only the effective address wraps to 32 bits. A fault exposes the
full 64-bit sum and retries at the paid load PC even when the load
would overwrite that sum. Both rules support all seven indirect forms.

Logic pairs follow the [register operations](registers.xlls). They
preserve the intermediate when the second destination differs. For
two immediate operations writing the same destination, preparation
evaluates the composition on zero and all ones. These two outputs
describe each bit independently, including sign extension. When
possible a single AND, OR, XOR or constant produces the result.

### Experimental register pairs

The [decode list](https://docs.xiangshan.cc/projects/design/zh-cn/nanhu/frontend/decode/)
and [decoder conditions](https://github.com/OpenXiangShan/XiangShan/blob/997cd5b35cfbd26586674aa553d0f04b27914cb2/src/main/scala/xiangshan/backend/decode/FusionDecoder.scala#L87-L459)
describe 26 pairs. The base fusion rules cover the four equal-shift
extensions. They also cover the four left shifts by
one through four followed by a register add. The other 18 rows map to
the independent flags below. Each needs `-Dpvm_fusion` and is off by default.

| Extra define | Rows | First instruction | Second instruction |
| --- | ---: | --- | --- |
| `-Dpvm_fusion_shift_uw` | 3 | Full left shift by 32 | Logical full right shift by 29, 30 or 31 |
| `-Dpvm_fusion_byte2` | 1 | Logical full right shift by 8 | AND with 255 |
| `-Dpvm_fusion_shr_add` | 4 | Logical full right shift by 29 through 32 | Full register add |
| `-Dpvm_fusion_bit_add` | 2 | AND with 1 | Word or full register add |
| `-Dpvm_fusion_clear_or` | 1 | AND with −256 | Register OR |
| `-Dpvm_fusion_mul7` | 1 | AND with 127 | Word register multiply |
| `-Dpvm_fusion_add_word` | 4 | Word immediate or register add | AND with 1 or 255, or zero or sign extension of the low halfword |
| `-Dpvm_fusion_logic_bit` | 1 | Immediate or register AND, XOR or OR | AND with 1 |
| `-Dpvm_fusion_logic_half` | 1 | Immediate or register AND, XOR or OR | Zero extension of the low halfword |

Each second instruction must read and overwrite the first destination.
For the shifted word, the decoder requires this dependency even though
the examples repeat the original source. Both shifts use exact raw
counts. Register consumers may read the temporary on either side or
both. The immediate mask for clearing a byte is signed. A positive
`0xf00` would discard the upper bits. Word sums and products follow
the [Gray Paper equations](../vendor/graypaper/text/pvm.tex). The low
16 bits suffice for halfword extraction, including sign extension from
bit 15. The byte-wise nonzero operation `ORC.B` has no PVM opcode and
is excluded from both logic rows.

A following indexed load keeps its add even when a preceding low bit
or right shift could claim it. With `-Dpvm_fusion_logic`, the general
logic rule handles every low-bit logic pair and single-use clear-byte OR.
The clear-byte rule can still handle an OR reading the temporary twice.
All other matches follow the left-to-right scan. A marker breaks a pair.
Direct suffix entry reads the live register and retains the original
block charge. Use the focused test command below with any of these flags.

### Additional prepared combinations

The [selection rules](fusion-llvm.md) cover six independent experiments
for indexed stores, literal consumers, multiply-add and logical extraction.
All require the parent fusion define and are off by default.

### Experimental CORE-V arithmetic, field operations and pointer updates

The [instruction tables](https://docs.openhwgroup.org/projects/cv32e40p-user-manual/en/latest/instruction_set_extensions.html)
describe the source operations. These flags independently select adjacent
PVM equivalents under `-Dpvm_fusion`. All are off by default. Like other
prepared handlers, they keep the original debit, interrupt PCs and
interior entries.

| Extra define | Table | Eligible operations |
| --- | ---: | --- |
| `-Dpvm_fusion_shr_mask` | 31 | Logical right shift and immediate AND with a positive contiguous low mask. Both writes survive when destinations differ. |
| `-Dpvm_fusion_insert_upper` | 31 | Keep the low N bits of the original destination, shift an independent source left N and OR the two results back into the destination. |
| `-Dpvm_fusion_clear_low` | 31 | Logical right then left shift with equal nonzero counts, matching widths and an overwritten temporary. |
| `-Dpvm_fusion_word_shift` | 34 | Word sum or difference followed by a word right shift with an immediate count. |
| `-Dpvm_fusion_full_shift` | 34 | Full-width counterpart of the word rule. |
| `-Dpvm_fusion_reg_shift` | 34 | Register sum or difference using the destination as accumulator, then a same-width right shift back into it by an independent register count. |
| `-Dpvm_fusion_mul_sub` | 44 | Register multiply followed by a same-width register subtraction with the product as its right operand only. |
| `-Dpvm_fusion_store_stride` | 19 | Extend post-increment stores to any signed immediate stride, including zero. |
| `-Dpvm_fusion_load_update` | 18 | Indirect load then full register add updating its base. The load must preserve both inputs of the add. |
| `-Dpvm_fusion_store_update` | 19 | Indirect store then full register add updating its base. The stored value can alias the pointer or stride. |

Only raw immediate counts within the operand width qualify. Upper
insertion requires N from 1 through 31 so the retained low mask fits a
positive signed immediate. The shifted temporary remains observable.
The existing second-byte rule retains its exact subset. A mask alone
already clears or sets a field where its signed immediate is representable.
An arbitrary shift and OR does not establish a field boundary.

The shift rules preserve the word or full result before each
logical or arithmetic shift, including immediate-minus-register order.
Rounding requires an explicit bias.

[CORE-V CV32E40P v1.8.3, Table 44](https://docs.openhwgroup.org/projects/cv32e40p-user-manual/en/latest/instruction_set_extensions.html#bit-x-32-bit-multiply-accumulate-operations)
defines `cv.msu` as accumulator minus product. Ragnaröx also accepts a
separate result register and full-width operands. The multiply writes
first, even when it overwrites a factor or the subtraction overwrites
the product. Word operations sign-extend after each write. Direct entry
at the subtraction reads the live registers and skips the multiply.
A marker breaks the pair. The pair takes precedence over a following
subtract-and-shift match and is independent of `-Dpvm_fusion_mul_add`.

Each access keeps its displacement and width. A failed access suppresses
the update. The original memory PC retries with live inputs and the paid
block charge. An indexed load or enabled indexed store keeps its add. A preceding memory pair
retains its earlier match.

### Coverage limits for [#214](https://github.com/jacogr/ragnarox/issues/214)

- The two Nanhu logic families have no PVM `ORC.B` operation. The
  [LLVM rules](fusion-llvm.md) require explicit zero extension for
  `ADD_UW`. PVM lacks floating-point operations and a dedicated
  accumulator move. The two PC-relative `AUIPC` cases in Singh et al.,
  Table I require an already resolved literal.
- Indexed stores require zero displacement. Indexed and post-increment
  store rules require register data. A register post-increment load
  cannot overwrite the base or stride because the add reads both
  registers after the load.
- Upper insertion requires the mask before the shift and writes back
  to the original destination. General middle-field insertion, variable
  field controls and untied register shifts fall outside these rules.
- Multiply-add and multiply-subtract exclude immediate factors and high products.
  Product minus accumulator reverses the order in Table 44. The
  halfword operations in Tables 41–43 require explicit operand selection
  and, where applicable, scaling or rounding.

### Experimental memory pairs

With `-Dpvm_fusion`, add `-Dpvm_fusion_load_pair` for two indirect 64-bit
loads or `-Dpvm_fusion_store_pair` for two indirect 64-bit stores. Both
experiments are off by default. They can be enabled separately or together.
The extra defines have no effect without the parent define.

[Singh et al., MICRO 2022, Table I](https://doi.org/10.1109/MICRO56248.2022.00026)
describe adjacent accesses through one base register at offsets eight
bytes apart. Ragnaröx also accepts a second offset eight bytes lower.
Displacements are compared as signed values. The first load cannot
overwrite the base. The last write wins if destinations alias. Stores
can use the base as a source.

The existing left-to-right scan gives earlier scaled and indexed loads
priority. A marker breaks adjacency. Only the first handler changes,
so the second PC remains independently executable. Switching memory
backends rebinds the pair and its scalar suffix.

One lookup can serve both accesses when the whole 16-byte span fits on
one accessible page with resident storage. Otherwise the two ordinary
accesses run in guest order with their own PCs. A first fault suppresses
the second access. A second fault preserves the first result and resumes
at the second PC with the block already paid.

For 32-bit fields, enable `-Dpvm_fusion_load_word_pair` or
`-Dpvm_fusion_store_word_pair` independently under the same parent.
[Riatti, section 3.2.5, Figure 32](https://hdl.handle.net/2117/425653)
describes contiguous loads through a common base. The word rules use
signed displacements four bytes apart in either direction and extend
the same addressing rule to stores. Each load independently sign- or
zero-extends its word. Repeated destinations are valid, and only the
second load may replace the base. Mixed field widths remain separate.

One permission check covers an eight-byte span only when it fits in a
single resident page. Page splits, address wrap, partial read-only
padding and region growth use the original accesses in guest order.
The same fault and retry rules apply as for the 64-bit pairs above.
A preceding indexed or scaled load, or an enabled immediate add with
a dependent load, retains its earlier match. A word pair takes priority
over a pointer update starting at its second slot.

After `make setup`, run the focused tests from the repository root.
Set `PVM_FUSION=1` to enable the parent flag. Add any flags from the table above or omit
either memory flag to test a subset. Repeat with `-O0` for the unoptimized build.

```sh
PVM_FUSION=1 tools/native-xllc test tests/pvm/pairs.xlls -O3 -Dpvm_fusion_load_pair -Dpvm_fusion_store_pair
```

### Interpreter comparison

Like the [locked PolkaVM interpreter](../verification/pvm/reference/Cargo.lock),
Ragnaröx prepares blocks lazily and dispatches through separate handler
and 16-byte operand arrays. A resolved branch selects an index from its
operands. By default both interpreters validate the two destinations during
preparation, resolve both edges and restart the branch. Ragnaröx
retains separate metadata for arbitrary entry,
pauses, faults and host continuations.

Preparation follows PolkaVM's
[`Compiler::unlikely`](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L4905).
Each `unlikely` contributes to pricing and emits no slot. A leading
marker still names the debit. Interior markers map to the next emitted
operation. A failed charge reports the requested PC. After payment a
fault reports the operation's own PC. Operand bytes stay unmapped.

Both interpreters price each block as they prepare it. Ragnaröx feeds each
original instruction into the same scheduler as `@gas.block` before lowering
its operands. The scheduler computes a 64-bit price. Prepared blocks
store a checked 32-bit price as in PolkaVM. If the price exceeds one
word, checked execution retains the full price. PolkaVM selects
one memory mode during compilation. Ragnaröx can change the selected
handlers between dispatches when callbacks replace RAM. The checked
interpreter and arena fallback test the mode per access.

## Generic host calls

`@host.run(program, machine, ram, callback, context)` and
`@host.prepared(owner, machine, ram, callback, context)` implement the
[host transition](../vendor/graypaper/text/pvm.tex). Each returns a
`%Invocation`. Start a fresh run with an uncharged machine. When retrying
after a fault, reuse the existing machine, RAM and context. A callback can
replenish gas, so the caller controls callback work and replenishment.

Prepared ecalli suspends at its own PC. The prepared runner keeps the
causing cell across the callback. A continuing reply advances to the
decoded next PC exactly once. The runner follows the
[PolkaVM host continuation](https://github.com/paritytech/polkavm/blob/acff91f0df4494b576471feb0c031066ab7406df/crates/polkavm/src/interpreter.rs#L3453-L3469)
by looking up the successor PC with the existing block payment. It
rechecks the live RAM backend before returning to prepared code.

A manual suspension retains no continuation after return. Local execution
and arena fallback use the checked instruction mask to advance. Once
fallback starts, execution stays checked across all remaining replies
in that invocation. Reentrant calls require disjoint owners and live state.

Pass a non-null `%Host(T)` callback and disjoint mutable context of type T.
The callback receives the unsigned index, then exclusive references to gas,
the 13 registers, RAM, context and a `%Reply` output initialized to Panic.
Gas and register references point into the live machine for this callback.
Their addresses need not match the caller's storage or remain stable across
calls. Use checked memory operations and preserve RAM ownership. Do not retain
references after returning or change the backing program. The callback
cannot change the PC or charge flag through this interface.

- Continue advances past the calling instruction exactly once.
- Panic and OutOfGas return the calling PC, existing charge flag and
  updated balance. Host changes to registers, RAM and context survive.
- Guest exits other than Host pass through without a callback.

The [deterministic stub](../tests/pvm/host.xlls) handles two calls, debits
gas, updates a register and writes checked memory. It also demonstrates a
page repair that neither invokes the host again nor prepays the block twice.

## Appendix B dispatch

Import `<rx-pvm:calls>` in an invocation callback. The generic interpreter
knows only the [host reply contract](#generic-host-calls). The invocation
chooses `&Environment::IsAuthorized`, `&Environment::Refine` or
`&Environment::Accumulate` before entering the guest.

Pass that environment, the complete call identifier and the borrowed
gas and registers to `@calls.common(env, n, gas, regs)`. A present
`%Reply` is final for this call. Forward it to the runner. An absent
reply delegates an available operation with gas and registers unchanged.
The callback must implement the delegated operation before continuing.

| Invocation | Available identifiers |
| --- | --- |
| Is-Authorized | 0–2 |
| Refine | 0–2, 7–15 |
| Accumulate | 0–6, 16–29 |

The [Appendix B](../vendor/graypaper/text/pvm_invocations.tex) mutators
for ΨI, ΨR and ΨA all implement gas (0) and the unknown branch here.
The [cost table](../vendor/graypaper/text/definitions.tex) charges ΩG
48 gas and unknown calls 1,000 in addition to the interpreter's block
price. ΩG writes the remaining balance to r7 on success. A shortfall
consumes the balance and leaves r7 unchanged. Unknown calls always write
WHAT to r7, including on exhaustion. Other registers, RAM and context
are untouched. An exact payment continues at zero gas.

Use `@calls.memory(rate, length)` for each separately rounded
`fnmemgas` term. Sum host costs in i128 and pass the total to
`@calls.charge(gas, cost)` before committing effects. A false result
means the balance is now zero and the callback must return OutOfGas.
`%Call` names the identifiers. `%HostCode` and `%InnerCode` encode
the two guest result domains as 64-bit words. Neither uses interpreter
exit numbering. See the [callback tests](../tests/pvm/calls.xlls).

For grow_heap (1), initialize `%Heap` with `@heap.init(image)` from
`<rx-pvm:heap>` once per standard sparse invocation. Keep the writable
data pages contiguous and let only `@heap.grow(heap, gas, regs, ram)`
extend them. Appendix B Ω♊ returns the exclusive page end in r7 and
charges 275 plus 121 per added page. Requests below the current end
or above the zone-rounded limit only query the end. A missing reply
means local backing is insufficient or unsupported. Stop the invocation
with a local resource error. See the [heap tests](../tests/pvm/heap.xlls).

For fetch (2), `@fetch.call(f, gas, regs, ram)` from `<rx-pvm:fetch>`
implements Appendix B ΩY. Supply an immutable `%Fetch` for the same
environment. All views must outlive the invocation and be disjoint
from guest memory. Supply encoded parameters for every environment,
entropy and counted inputs with individual tagged entries for Accumulate,
and the encoded package, raw configuration and token, encoded context,
counted summaries, individual summaries and raw payloads for both
package environments. Refine also supplies the item index, authorization
trace and per-item extrinsic and import rows. Unused fields may be zero.

Selectors and indices in r10–r12 retain their full width. The selector
price uses the requested length in r9 before clipping to the source
at offset r8. A missing value returns NONE. A present value returns
its full length, even when zero. Only the copied span at r7 must be
writable. A failed copy preserves r7 and guest bytes. See the
[fetch tests](../tests/pvm/fetch.xlls).

### Preparing fetch inputs

`<rx-pvm:parameters>` stages the 29 fixed-width fields in Appendix B
ΩY selector 0. Only the complete Full and Tiny profiles from
`<rx-types:config>` are supported. Tiny uses the pinned
[jam-test-vectors profile](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc3/README.md)
and the gas allowances from that module. The four-byte lookup horizon
at offset 74 matches [report admission](../stf/REPORTS.md). Full uses
14,400 slots under [Appendix B](../vendor/graypaper/text/pvm_invocations.tex)
and the [Full constants](../vendor/graypaper/text/definitions.tex).
Tiny uses 24 slots. The [Tiny report fixture](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/reports/tiny/lookup_anchor_not_recent-1.json)
rejects slot 13 at slot 38. The [fuzzy block 74 trace](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/traces/fuzzy/00000074.json)
also exercises the selector through a guest storage write.

For Accumulate use `@fetch.accumulate(config, entropy, inputs, bytes, slots)`
from `<rx-pvm:fetchacc>`. Reserve 122 bytes plus the counted input
encoding and one disjoint `%Bytes` slot per entry. Pass the posterior
entropy hash. The returned views borrow entropy and both buffers.
`<rx-types:accinput>` takes the filtered transfers and operands in §12
order. It stages the transfers first, then the operands. Appendix C
encodes a transfer with a fixed 128-byte memo and an operand with a
general natural gas limit. `@accinput.stage` writes selector 14.
`@accinput.index` also records each tagged entry for selector 15.

For Is-Authorized use `@fetch.package(config, wire, scratch)` from
`<rx-pvm:fetchpackage>` with one complete canonical package and a
disjoint `%PackageScratch`. Both aggregate gas allowances must fit the
selected profile (Gray Paper equation `wplimits`). The decoded package and fetch views borrow
both. The 62-byte summaries in selector 12 share the counted sequence
in selector 11. For Refine, set the returned fetch environment to
Refine and supply the item index, trace and both data matrices.

A missing result means invalid inputs or inadequate workspace. Discard
partial scratch on failure. See the [input](../tests/types/accinput.xlls),
[Accumulate](../tests/pvm/fetchacc.xlls) and
[package](../tests/pvm/fetchpackage.xlls) cases.

## Standard initialization

`@standard.decode(container, args)` in `<rx-pvm:standard>` checks the
[standard Y format](../vendor/graypaper/text/pvm.tex). After a variable
metadata blob, the fixed little-endian lengths are three bytes for
read-only data, three for writable data, two for extra heap pages and
three for stack bytes. The two data segments follow, then a four-byte
length and exactly that many raw program bytes. Metadata is ignored.
Arguments are a separate input of at most 2²⁴ bytes.

The decoded `%Image` borrows both inputs. Use only an unchanged decoded
image with `@standard.init(image, pc, gas, pool)`. Supply a disjoint
exclusive pool of at least `image/pages` slots. Insufficient capacity
returns a local resource failure before any slot changes. The resulting
`%Initial` owns its scalar machine and borrows the pool. Once installation
finishes, RAM contains copies. Keep the raw blob live and unchanged if
using its separately validated program.

| Region | Location | Access |
| --- | --- | --- |
| Read-only data | 0x10000 | Read |
| Writable data and extra heap | 0x20000 plus read-only length rounded up to 64 KiB | Read and write |
| Stack | Ends just before 0xfefe0000 | Read and write |
| Arguments | 0xfeff0000 | Read |

Map actual lengths rounded up to 4096 bytes, with zero padding, as in
[Ragnarök's initializer](https://github.com/jacogr/ragnarok/blob/master/src/pvm/initialize.nim).
Extra heap pages and the stack begin zeroed. All gaps are inaccessible.
Register 0 holds the halt sentinel, register 1 the stack top, register 7
the argument base and register 8 the argument length. The other registers
start at zero. The [layout tests](../tests/pvm/standard.xlls) also check
malformed lengths, empty regions and large declarations with a tiny pool.

## Argument invocation

`@invoke` from `<rx-pvm:invoke>` runs one fresh standard program with the
container, byte PC, gas, arguments, callback, context, page pool and output
slice. Keep the inputs live and unchanged and supply disjoint
mutable context, page pool and output storage. The returned `%Result`
contains the gas consumed, an outcome and a read-only output view into
the caller's buffer. Reusing the page pool does not invalidate this view.

- Malformed setup or an invalid raw program returns Panic with zero gas
  consumed. Guest panic and page fault return Panic with actual consumption.
  An out-of-gas exit returns OutOfGas.
- Halt returns Output. Registers 7 and 8 select a natural start and length,
  with no wrapping. An unreadable interval returns empty output, including
  when it exceeds local capacity. Readable data is copied only after the
  entire range and destination capacity pass, as in
  [Ragnarök's capture rules](https://github.com/jacogr/ragnarok/blob/master/src/pvm/output.nim).
- Local failures use `%Limit`.
  Resources means insufficient page or output storage. InvalidGas indicates
  that the final balance exceeded the initial gas and unsigned consumption
  would underflow. Host mutations before a local failure are not rolled back.

The [invocation examples](../tests/pvm/invoke.xlls) include a two-byte
`jump_ind r0` program that immediately returns its arguments for 22 gas.

## Open questions and follow-ups

The [verification record](../verification/pvm/README.md) distinguishes
locally tested decisions from direct comparisons. On merged master run
`make verify-pvm` for the optional Rust reference lane. The ordinary suite
covers every opcode. The generated differential programs exercise the
three-register table, with separate fixed programs for other behavior.

- Revisit access ordering for wrapping, final-byte and cross-page
  exceptions if the paper clarifies [memory priority](#how-memory-exceptions-are-ordered)
  (GP-PVM-001, 002, 008). Keep a separate expectation for each layout.
- Keep the [negative-target price](#instruction-costs) (003), [final
  terminator admission](#validating-a-program) (004) and [zero-width
  count](#pvm-blob-framing) (006) visible when updating either pin.
  Recheck the 104 admission differences on a new interpreter release.
- The [unsigned gas domain](#machine-state-and-exits) (010) extends beyond
  the reference API. Preserve local high-bit cases until a reference can
  accept the same balances. The v0.8.1 bounds and destination nibble
  rules already account for 005, 007 and 009.
- Further differential work could exercise mixed control and memory
  programs and standard image loading. JIT execution and protocol state
  are outside this interpreter's scope.

## Local workload baseline

Run the [workload](../verification/pvm/baseline.xlls) on merged master only.
It validates one raw program, starts with r1 zero and r2 one, and executes
`add_32` and a backward jump one million times. Each block consumes 15 gas.
The next debit stops at PC zero with OutOfGas. The executable checks
r1 = 1,000,000 and zero gas. A nonzero process status
signals a failed check. Elapsed time has no pass threshold.

After `make setup`, use the following commands from the root with Python 3.

```sh
mkdir -p build/verification/pvm
tools/native-xllc build verification/pvm/baseline.xlls -O3 -o build/verification/pvm/baseline
python3 - <<'PY'
import statistics, subprocess, time
exe = 'build/verification/pvm/baseline'
subprocess.run([exe], check=True)
samples = []
# Include process startup in each measured invocation.
for _ in range(7):
    start = time.perf_counter_ns()
    subprocess.run([exe], check=True)
    samples.append((time.perf_counter_ns() - start) / 1e6)
print(samples, 'median ms', statistics.median(samples))
PY
```

On macOS arm64 with xllc 0.0.261226.2301-a95ee16 at
[a3e1aba](https://github.com/jacogr/ragnarox/commit/a3e1abad05c01147e8b5e3c602a909a89eebf327),
the same source compiled from the build directory took a median **253.8 ms**
(range 250.3–315.1 ms) across seven processes after one warm-up. These
wall-clock measurements include startup and validation. They exclude
compilation and describe only this register and control-flow loop.
