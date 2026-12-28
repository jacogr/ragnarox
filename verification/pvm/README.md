<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# PVM differential verification

Run on merged master only, from the repository root on a native 64-bit
host. Use a system linker, stable Rust and Cargo (PolkaVM requires Rust
1.86 or newer), and network access to GitHub and crates.io on first use.

```sh
make verify-pvm
make verify-pvm PVM_FUSION=0
```

Both commands use tail dispatch unless you set `PVM_TAIL=0`.
The first command uses `-Dpvm_fusion`. The second omits it and runs the
same snapshots with one instruction per prepared operation handler.
The target runs setup and passes `XLLC` to [run.sh](run.sh). The
[verification workflow](../../.github/workflows/verify-pvm.yml) runs only
on pushes to master. The optional runner builds one optimized xllc object and uses Cargo
`--locked` with its own cache and target under `build/verification/pvm/`.
A failed build, unavailable backend, budget overrun or unexpected comparison
fails the command. Ordinary setup and PR checks need no Rust installation.

## What is compared

The [reference probes](https://github.com/jacogr/ragnarok/blob/master/spec/pvm-reference-runner.md)
informed the public API selection. The [pinned PolkaVM source](https://github.com/paritytech/polkavm/tree/acff91f0df4494b576471feb0c031066ab7406df)
provides the JamV1 interpreter, dynamic 4096-byte pages, synchronous metering
and the full L2-hit cost model. Backend selection is checked at runtime.
The [vendored paper](../../vendor/graypaper/text/pvm.tex) governs local behavior.

The fixed wires in [main.rs](reference/src/main.rs) are raw code-and-jump-table
sections. The four one-opcode admission cases check trap, reserved byte 255,
final fallthrough and final conditional 170. The last two must pass local
validation and fail reference module validation (GP-PVM-004). A module
construction error of another kind fails the run.

The six fixed runs derive from this repository's
[interpreter](../../tests/pvm/interpreter.xlls), [host](../../tests/pvm/host.xlls),
[scalar](../../tests/pvm/scalar.xlls) and [halt](../../tests/pvm/invoke.xlls)
examples at 2edf4e517bfb84caa8a578b662b68fcb22e54610. They cover trap,
underfunded and exact halt, two successive host calls and two cross-page
repairs (load and store). Start at PC zero with one zeroed writable page
at 0x10000. Host replies add the index to r7 at no gas cost. A fault at
0x11000 installs the second writable page and retries the same instruction.

The bounded generator uses xorshift64 (left 13, right 7, left 17) from
0x50812026d1ff0001. For each opcode 190 through 230 in order, 64 cases
take the low bytes of two draws as operands and thirteen full draws as
registers. Each program ends in trap. Replay the entire deterministic
sequence with the command above. Mismatch diagnostics include the wire,
initial registers, gas and event number for execution comparisons.

Each reference instance stays live. For every execution snapshot the
single-threaded bridge compares the ordinary runner with two prepared
replays. The second reuses the first replay's decoded instructions and
prices. All three start from independent machine and page state and must
agree on all 18 output words, mapped extent and every mapped byte.
The bridge replays a prefix from the same initial values for each snapshot,
with two pages and at most three interrupts. The reference runs with at
most 1000 initial gas. Only the frozen loop has a back edge. Its two
blocks have positive prices and the initial balance is 512. Compare first-block price,
interrupt sequence and detail, remaining gas, PC, all 13 registers, mapped
extent and every mapped byte before each reply and on exit. Halt and panic
use outer Psi PC zero. The reference's internal charge flag and scheduler
state have no public equivalents. Retry gas checks the effect of retaining
a charge. Backend-specific next-PC bookkeeping is observed via resumption.

## Frozen conformance cases

[corpus.rs](reference/src/corpus.rs) encodes all ten PVMFUZ01 snapshots from
[Ragnarök's curated replay set](https://github.com/jacogr/ragnarok/tree/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm-upstream-fuzz).
The [SHA-256 inventory](https://github.com/jacogr/ragnarok/blob/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm_upstream_fuzz.fixture.json)
was checked during extraction. The original observations used PolkaVM
69e5b87c9888bc4f94cabdadc9661cf68a1bfbfa. The current comparison also
requires the live pinned interpreter to agree. No fixture download is
needed at runtime.

To reproduce the extraction, pair suffixes `-0.bin` and `-1.bin` for fault,
halt, loop-gas, mapped-store and trap-register. Read little-endian wire
length at byte 8 (4 bytes), initial gas at 12, tag at 20 (one byte),
remaining gas at 21, raw PC at 29 (all ones means absent) and fault page
at 37 (4 bytes). Tags 1 through 4 denote insufficient gas, trap, halt and
fault. The two 13-word register sets start at 41 and 145. The wire begins
at 249 and two 8192-byte images follow. Each word is eight bytes.
Both pages start writable with byte i equal to (17i + 3) modulo 256.
Encode changed bytes and registers as sparse replacements and check the
entire reconstructed result. The historical PC checks the live reference
before terminal normalization. The frozen fault ends without a repair.

The [admission matrix](https://github.com/jacogr/ragnarok/blob/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/reference/polkavm_memory/src/bin/validation.rs)
adds 22 final opcodes × 3 operand lengths × 2 reachability conditions.
All 132 are locally valid. Only trap and the four unconditional jumps pass
reference admission in every permutation. The other 102 differences are
GP-PVM-004, in addition to the two single-opcode examples.

## Recorded results

The [first driver run](https://github.com/jacogr/ragnarox/commit/494d95ced8913874e06ad3560664ac39239a8d76)
on macOS arm64 matched 2,634 snapshots. The [first Linux run](https://github.com/jacogr/ragnarox/actions/runs/52096108433)
reproduced that result before the frozen cases were added.

At [a3e1aba](https://github.com/jacogr/ragnarox/commit/a3e1abad05c01147e8b5e3c602a909a89eebf327),
local macOS arm64 (Rust 1.99.0) and the [Ubuntu verification job](https://github.com/jacogr/ragnarox/actions/runs/52096427970)
(Rust 1.100.1) both used xllc 0.0.261226.2301-a95ee16 and the locked
PolkaVM 0.37.0 interpreter. The [ordinary checks](https://github.com/jacogr/ragnarox/actions/runs/52096427923)
also passed on that commit.

| Comparison | Cases | Result |
| --- | ---: | --- |
| Single-opcode admission | 4 | 2 agreements and 2 GP-PVM-004 differences |
| Final terminator matrix | 132 | 30 agreements and 102 GP-PVM-004 differences |
| Fixed executions | 6 | All 10 interrupt snapshots matched |
| Frozen JamV1 executions | 10 | All 10 snapshots matched both references |
| Generated executions | 2,624 | All 2,624 snapshots matched |

There were no unexpected differences. The 104 expected differences all
concern admission. They have no reference execution to compare. The 2,644
matched snapshots represent 2,640 executions, counting host and page
suspensions separately from their subsequent exits.

## Limits

See the [discrepancy register](https://github.com/jacogr/ragnarok/blob/master/spec/graypaper-discrepancies.md)
and [local decisions](../../pvm/README.md). Apart from the explicit
admission differences, there is no mismatch allowance. The generated D
byte exercises low-nibble decoding (009). Excluded domains include wrapping
and final-page accesses (001/002), negative branch pricing (003), zero-width
nonempty tables (006), read-only plus absent page precedence (008) and
gas above signed i64 (010). The paper now bounds table width, count and
code size (005/007). Large boundary allocations are outside this run.
Protocol state (011), standard image loading, host-specific services,
other ISAs, JITs and upstream fuzz targets are outside this comparison.
These curated cases do not establish full ISA conformance. The
[JAM test vectors](https://github.com/w3f/jamtestvectors/tree/1dc503af37ae8ecc7b6e24a393f6102801c0c80c)
contain no standalone PVM suite at that revision. Their state transitions
and traces require protocol services outside this interpreter.
