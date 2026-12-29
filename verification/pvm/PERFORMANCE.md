<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# PVM interpreter performance

On `master`, use Python 3.9+, curl, zstd, stable Rust and the normal project
toolchain on Linux or macOS. The [workflow](../../.github/workflows/bench-pvm.yml)
runs `make bench-pvm` once per native Linux architecture (x86-64 and ARM64)
on each push to master. Results go to `build/verification/pvm/performance/`.

Manual runs use the same comparison and artifact paths. Prepared handlers
always use LLVM `musttail`. Ordinary runs use xllc `-O3` without fusion
and the locked Rust release profile. On both architectures the automatic
workflow compares Ragnaröx with PolkaVM across all 22 workloads in the
process-first, fresh admission and reused windows.
Use `make bench-pvm PVM_FUSION=1` for an explicit fused run. Native x86-64
requires CPU and OS support for x86-64-v3. The [launcher](bench_compiler.py)
passes `-march=x86-64-v3 -mtune=generic` to Clang for the bridge tests and
objects. Cargo gets `-C target-cpu=x86-64-v3` for the same pass, retaining
other flags from `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS` in precedence
order. ARM64 keeps its ordinary CPU settings. The historical DOOM
comparison uses its original driver and compilation settings.

New JSON records `optimization`, both bridge compiler commands under
`bridges`, and `target` when an ISA was explicitly selected. Historical
reports retain their original labels. Avoid combining measurements
across changes in compiler settings.

Ragnaröx and PolkaVM use synchronous gas on the same inputs. The
[synthetic](perf.xlls) and [compiled](guest.xlls) bridges call the prepared
host API directly. The driver tests both before timing. Event and memory
limits, host validation, process timeouts and outcome checks still apply.

Each artifact includes `summary.md` and `results.json`. Schema 8 records
the sampling windows, engine order per round, CPU and wall nanoseconds for
every call, toolchain, revision, fixture hashes and bridge flags. The run
fails on missing samples or incorrect results. Timings have no pass threshold.

Schema 8 names the dispatch mechanism in `dispatch`. It retains the isolated
sampling windows introduced in schema 7. Before schema 7, synthetic cases shared one process per
engine, and the compiled reference had already run to generate expected
results before both engines were timed in one process. The previous cold
column mixes those effects. Replay older reports with the scripts at their
recorded revision and keep those earlier cold samples separate.

## How to read the comparison

Each of the 22 workloads gets six paired rounds. A round runs one fresh
process per engine and case, sequentially on the same runner. Each engine
goes first three times. No other workload or interpreter runs in that
process before the first timer starts.

| Window | Zero-based sample | Work inside the timer |
|---|---|---|
| Process-first | 0 | Admit and execute the program for the first time in this process. |
| Fresh admission | 1 | Admit and execute again after discarding the first program state. The process has already completed one checked call. |
| Warmup | 2–3 | Restore guest inputs and run the second program again. Retain the observations only in JSON. |
| Reused | 4–13 | Restore guest inputs and run with the second program’s prepared code. |

Each admission includes input setup and lazy preparation during execution.
Discarding the first instance happens outside the timer. Ragnaröx can
reuse its backing storage, while PolkaVM constructs a new instance.
Process-first excludes executable launch and fixture I/O. It can include
first-touch faults and does not guarantee cold OS or hardware caches.

For each window, take the median wall time in each process, then the
median of the six results per engine. Ratios divide unrounded Ragnaröx
time by PolkaVM time. A value of 2× means Ragnaröx took twice as long.
Compare within one job. Scheduling, clock resolution and runner hardware
can distort small differences, particularly for sub-microsecond calls.

Both engines run the same code, initial registers, gas and memory. We build
xllc at `-O3` and the locked Rust reference in release mode. PolkaVM uses
the JamV1 interpreter with synchronous full L2-hit pricing and dynamic
paging for memory cases. Reused calls keep the program and restore guest
inputs including mappings inside the timer. Execution includes host replies
and result collection. Checks cover halt, remaining gas, registers, host
count, mapped bytes, permissions and holes. The harness compares the output
after timing. Process startup, fixture parsing and reporting are excluded.

The [fixture](reference/examples/micro.txt) contains the synthetic group from
[Ragnarok PVMBEN01](https://github.com/jacogr/ragnarok/blob/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm-benchmark.bin)
(SHA-256 `3d7ac5bd063d1ef09d29e4c3d701ee983e0a23a94213c4d750561cd9d3a2559b`).
It preserves wire bytes, inputs and independent expected results. Each
mapped pair has 8192 bytes initially filled with 33 except for the indicated
little-endian word. Sparse cases use 64 pairs with 8192-byte gaps.
These microbenchmarks do not estimate throughput for compiled guests or a
complete JAM workload.

## Compiled guests

The second table covers all eleven compiled cases from the same
[Ragnarok suite](https://github.com/jacogr/ragnarok/blob/9f14fa22954fa2b0d755dae2f731d9084982a26a/spec/pvm-ci-performance.md).
The [input manifest](guests.py) pins SHA-256 digests and downloads the four
checked binaries from that revision into the ignored build directory.
If the raw download fails after retries, setup requests the same path
and revision through the GitHub Contents API. A digest mismatch stops
the run on either route.
See the original licenses and build recipes for
[minimal and memset](https://github.com/jacogr/ragnarok/tree/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm-guests),
[sieve](https://github.com/jacogr/ragnarok/tree/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm-sieve)
and [Pinky](https://github.com/jacogr/ragnarok/tree/9f14fa22954fa2b0d755dae2f731d9084982a26a/tests/fixtures/pvm-pinky).
Ragnarok itself is never built or measured.

- Minimal and memory fill run at 1,000 and 100,000. The checked entry
  validates the fill and the driver checks the returned count.
- Sieve counts primes up to 1,000, 10,000, 100,000 and 10,000,000.
- Pinky runs a frame after nine initialization frames.
- DOOM uses the pinned [PolkaVM test data](https://github.com/paritytech/polkavm/tree/acff91f0df4494b576471feb0c031066ab7406df/test-data)
  and [shareware WAD and license](https://github.com/paritytech/polkavm/tree/acff91f0df4494b576471feb0c031066ab7406df/examples/doom/roms)
  already in the Cargo checkout. The driver links the upstream 64-bit ELF
  for JamV1 with a 16 KiB stack. It measures initialization and one gameplay
  tick after 1,320 warmup ticks separately. The last video output must
  match the upstream 640 × 400 frame, ignoring the unused X channel.

A separate `guests prepare` process uses PolkaVM to produce the initial
state and expected result of each workload once. The parent regenerates
the files for each build and checks their SHA-256 digests before and after
measurement. Files remain in the local build directory. Each
`guests sample ENGINE CASE` child opens only its own fixture. It decodes
the envelope without constructing a module or running either engine.
Both engines use the same recorded inputs, registers and expected outputs.

The admission boundary reflects the two APIs. Ragnaröx starts with the
extracted JAM wire and supplied memory layout. PolkaVM starts with the
in-memory module bytes and constructs its module and instance. Linking
and fixture creation are outside both timers. Both restore initial state
inside the timer.
Both compiled guest paths use bounded RO, RW and stack regions. The
module map, initial blob bytes and expected page headers come from the
untimed input preparation. Ragnaröx validates the map and resets writable
residency on every call. PolkaVM creates a fresh instance on each admission
and resets its memory on reuse. Both read original data and zero
padding until a write extends the resident RW prefix or stack suffix.
The six synthetic memory cases still use dynamic pages.

| Timed writable snapshot replay per invocation | Pages | Bytes |
|---|---:|---:|
| Pinky after initialization | 134 | 548,864 |
| DOOM tick after initialization and 1,320 transitions | 4,189 | 17,158,144 |
| Other nine compiled cases including DOOM init | 0 | 0 |

For initialized calls each interpreter overwrites every writable page
in address order after reset and before guest entry. Neither overwrites
RO. The counts above exclude normal initialization and guest or host
stores. The [runner](reference/examples/guests.rs) checks completed bytes
for each interpreter after every timed call. The [bridge](guest.xlls) also checks
the page order and permissions against the module map. Final comparisons
include all mapped bytes, including untouched data and stack padding.

The synthetic bridge uses the inline PC map. The compiled guest bridge
supplies a separate 4 MiB workspace and requires an exact map at admission.
Both bridges reject results if any invocation since admission used checked
fallback. This includes exhaustion of the 131,071 handler slots.

Ragnaröx reserves a fixed 64 MiB writable buffer and grows residency in
4 KiB increments. PolkaVM manages vector capacity and stack growth.
Both interpreters select scalar memory handlers when preparing a block.
Ragnaröx checks the live RAM mode on prepared entry and after continuing
host replies. Switching between standard regions and dynamic pages scans
published slots to update scalar handlers. Replacing RAM in the same mode
requires no scan. Admission and allocation costs can differ.
This series changes the restoration boundary from the
sorted page images used through d3c5906. Compare revisions accordingly.

Each call must halt with the expected registers, gas, mapped memory and
ordered audio, video and stdout bytes. Both timed paths write event headers
and payloads directly into separate 4 MiB buffers allocated before timing.
Each invocation starts at offset zero. The PolkaVM driver uses
`read_memory_into` for the payload. Earlier runs allocated a temporary
vector for each PolkaVM event and copied it into the output buffer.
I/O, linking, snapshot preparation
and comparisons are untimed. The report uses `rx` and `polkavm` as the engine keys
in both the synthetic and compiled guest rounds. The top-level `polkavm`
field identifies the pinned source revision.

Read all three windows separately for each architecture. Ratios above
1 help identify where to investigate invocation costs. Repeat measurements
when differences are small or results vary across runs.

## Instruction census

The [pair census](pairs/README.md) runs separately from timing. It uses
the unfused interpreter and reserves independent programs for validation.

## Manual linked interpreter inspection

Linked inspection and the ISA comparison locate both the initial indirect
call and the indirect tail jump from the debit handler. The memory
diagnostics use those same links.

Dispatch [Inspect linked PVM interpreters](../../.github/workflows/pvm-linked.yml)
on `master` for Linux x86-64. The job runs `make bench-pvm` before
inspecting the two measured release examples. The
`pvm-linked-x86_64-<attempt>` artifact expires after three days. Its root
contains the original `results.json`, `offsets.json`, `perf.asm`, `perf.symbols`,
`guests.asm`, `guests.symbols` and `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`
there. Executables, companion objects and input assets stay on the runner.

The [inspector](linked.py) matches the entire unlinked bridge text against
a companion retaining local labels. Two exported symbols anchor its
offsets in each linked example. The report records executable and object
SHA256 digests, linked virtual addresses before relocation at load time,
function sizes, register and indexed calls and jumps, and bridge offsets.
It checks the bytes of the selected Ragnaröx leaf handlers and indirect
transfers in the linked image. Dispatch functions may contain relocations.
PolkaVM ranges come from the linked non-debug symbols. Use the named
headings in the disassembly for private ranges because the disassembler
may print the nearest surviving symbol.

Use the dispatch ranges in `offsets.json` to distinguish the interpreter
loop from indirect host callbacks.

### Memory diagnostics

The manual job also records the dynamic u64 load and store handlers in
the original `perf.asm` file. Look for Ragnaröx `thread.load64` and
`thread.store64` and PolkaVM `load_indirect_u64` and `store_indirect_u64`
with `DynamicMemory, false`. Out-of-line PolkaVM u64 memory helpers are
included when present. These are static ranges in the original synthetic
link. They give no execution counts or timings for individual instructions.

After inspection, [memory_diagnostics.py](memory_diagnostics.py) writes
`diagnostics/memory.json`, `micro.txt` and `SHA256SUMS` separately. The JSON
binds the runs to the adjacent `offsets.json` by SHA256 and records
the guest executable, synthetic object, diagnostic link, source and fixture
hashes. Each case uses the ordinary three windows across 16 paired rounds.
Raw samples retain wall and process CPU nanoseconds.

- The two Minimal cases and both memset sizes use the original guest link
  and checked fixture hashes. Each child measures one engine and one case.
- A separate locked build uses unchanged `perf.rs`, the measured
  `perf.o` and a generated fixture. Each paired round alternates which
  engine runs first. The same shuffled cases use 1, 100, 1000 or 4000
  iterations at offsets 0, 4 and 8 within the first of two mapped pages.
  Gas starts at `52*n + 29` and finishes at seven. Both engines check the
  registers, gas, host count and memory. Offset 4 is unaligned and stays
  within the page. The linear fit of reused wall medians against iteration
  count estimates fixed cost and incremental loop cost for each offset.
  The intercept extrapolates to zero iterations. The slope includes
  arithmetic, control flow and dispatch alongside memory access.

## Manual x86-64 ISA comparison

Dispatch [Compare PVM x86-64 ISA levels](../../.github/workflows/pvm-isa.yml)
on `master`. The [driver](isa.py) checks Linux loader support for v3,
then runs all 22 cases in order at `x86-64`, `x86-64-v2` and
`x86-64-v3` on one runner. Each pass gets fresh objects and a separate
Cargo target directory. The [launcher](bench_compiler.py) forwards
`-march=<level> -mtune=generic` through xllc at `-O3`. Locked release
builds use `-C target-cpu=<level>` for PolkaVM and both examples.

The artifact contains a combined `summary.md` and one `results.json` per
level. Each JSON includes the ordinary samples, compiler arguments,
hashes, linked addresses, disassembly and ELF notes. The linked 64-bit
population count handlers must use `popcntq` at v2 and v3 only. The
leading-zero handlers must use `lzcntq` at v3 only. These checks cover
both interpreters in both examples. The requested code generation level
does not establish the minimum CPU for an entire executable. Check the
reported ISA requirements for xllc, Clang-selected startup objects,
bridges and final links. A higher ELF requirement leaves the measurement
in the report and limits portability conclusions.

Read all three windows separately. The two baseline ratios divide
each interpreter’s time by its own x86-64 time. The paired ratio divides
Ragnaröx time by PolkaVM time at the same level. Sequential measurement
can introduce variation. The explicit levels replace the ordinary v3 selection for this comparison.

## Manual optimization comparison

Run **Compare PVM optimization levels** on `master`. Each Linux job runs
the full suite at `-O2` and then `-O3` on one runner. The regular
push series uses `-O3`. Keep these results separate from that series.

The [launcher](bench_compiler.py) selects the level for the same bridge
tests and objects. It checks the Clang command emitted by xllc. A fresh
Cargo target supplies release flags for PolkaVM. The second pass reuses
that target. Both passes check that Cargo links the correct guest and
synthetic objects and uses `-C opt-level=3` for the release examples.
Matching level numbers across compilers do not imply identical code.

Each architecture artifact contains a summary and separate `O2/results.json`
and `O3/results.json` files with tool versions, build evidence and raw
samples for both interpreters. The table divides Ragnaröx elapsed time
at O3 by elapsed time at O2 using the same three windows and six paired
rounds. Runner load can change between passes. There is no timing threshold.

## Manual DOOM initialization comparison

Run [Compare DOOM initialization](../../.github/workflows/doom-init.yml)
on `master` for [#154](https://github.com/jacogr/ragnarox/issues/154).
It takes no inputs. One Linux x86-64 job builds `986cc49` (#152), `76cfaa3`
(#153) and `00e037e` (#158) in order with the same toolchain and pinned
PolkaVM. The `pvm` and `codecs` trees in #152 and #156 are identical. Each build
runs the complete checked guest suite in a fresh process. Only the DOOM
initialization samples enter the timing report. Each revision supplies its
historical `guest.xlls` bridge, which must be identical across the three
commits. The Rust driver, guest preparation script and vendor revisions
must still match the current checkout.

The artifact includes a summary, raw paired CPU and elapsed nanoseconds,
input hashes, toolchain details and linked disassembly. Addresses are ELF
virtual addresses before runtime relocation. A separate compilation keeps
local labels. Its text must match the measured object byte for byte.
The report includes `thread.dispatch` when emitted separately. A dash marks
builds without a separate symbol.
Where user counters are available, a second `perf stat` pass counts the
whole guest process including both engines, other cases and checks.
These totals cannot isolate DOOM or either engine. The workflow never
changes runner permissions.

## One-off comparison with Ragnarok

Apple M1 Max, macOS ARM64, Ragnaröx `26ea351`, xllc `a95ee16`, PolkaVM
`acff91f0`, rustc 1.99.0. Ragnarok `9f14fa22` used Nimony 0.6.3 and
Apple Clang 21 with its native performance build, interpreted backend and
prepared pricing. Its driver accepted zero process CPU ticks on short
samples because of clock granularity. Elapsed timers and guest checks
were unchanged. All six engine orders ran twice, sequentially on one host.
Each engine completed 1,716 checked invocations.

Times below are microseconds per invocation. Both ratios use reused times.
Ragnarok's cold call includes capturing the source machine. It can reuse
an immutable source snapshot, whereas Ragnaröx and PolkaVM repopulate guest
memory. The sparse rows therefore include different restoration strategies.

| Case | Cold RX | Cold PolkaVM | Cold Ragnarok | Reused RX | Reused PolkaVM | Reused Ragnarok | RX/PolkaVM | RX/Ragnarok |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| arithmetic-10000 | 4722.355 | 165.917 | 165.292 | 4655.927 | 125.854 | 117.635 | 36.99× | 39.58× |
| memory-aligned-1000 | 1218.042 | 43.209 | 32.708 | 1193.458 | 20.459 | 16.125 | 58.34× | 74.01× |
| memory-crossing-1000 | 1207.229 | 60.584 | 22.020 | 1206.688 | 55.438 | 16.938 | 21.77× | 71.24× |
| hosts-aligned-1000 | 2347.812 | 72.041 | 111.792 | 2345.239 | 62.542 | 100.323 | 37.50× | 23.38× |
| hosts-crossing-1000 | 2343.562 | 102.874 | 106.459 | 2328.666 | 97.031 | 101.240 | 24.00× | 23.00× |
| arithmetic-1 | 3.979 | 3.104 | 3.729 | 0.750 | 0.042 | 0.334 | 17.86× | 2.25× |
| arithmetic-16 | 10.000 | 2.708 | 2.729 | 7.792 | 0.250 | 0.541 | 31.17× | 14.40× |
| bits-mixed-1000 | 931.042 | 46.250 | 25.188 | 907.782 | 32.063 | 19.125 | 28.31× | 47.47× |
| sparse-aligned-1000 | 1267.479 | 129.292 | 122.228 | 1226.906 | 67.125 | 17.063 | 18.28× | 71.91× |
| sparse-crossing-1000 | 1227.979 | 119.084 | 78.291 | 1230.614 | 115.781 | 17.782 | 10.63× | 69.21× |
| blocks-alternating-1000 | 653.563 | 27.250 | 28.000 | 648.479 | 17.636 | 15.875 | 36.77× | 40.85× |

## Matched pair dispatch comparison

Only the two current arms isolate the cost of fusion. Both use `musttail`
dispatch. The historical baseline uses a shared loop and an older
interpreter, so comparisons against it include both differences.

The manual [pair workflow](../../.github/workflows/pvm-pairs.yml) runs on master. Each architecture
gets its own runner. Compare variants within one job. Each job
stages the PVM and codecs from `7edad9300ee3eb8414bafd52db0f21fc8c11391a`
and the measured revision under `build/`. The historical arm uses the
synthetic bridge from `19a9652` to preserve its intrinsic signatures and
module order. All variants use the current Rust drivers, xllc, vendor
inputs, fixtures and locked release PolkaVM. The job
checks vendor inputs and pinned reference dependencies against the baseline. The pairs arm
explicitly enables `-Dpvm_fusion` for the measured objects,
companion expansions and dispatch probes. Both the baseline and the
current control omit the define. Only the pairs arm contains the 22
specialized handlers for bit extraction, address calculations, indexed
loads, scaled loads and post-increment stores. The eight store handlers
cover four widths on dynamic pages and standard regions.

The first pass measures baseline, current and pairs. The second runs the
same binaries in reverse variant order, verifying executable hashes.
Each variant includes a separate PolkaVM measurement in both passes.
Each workload aggregates twelve processes per engine across the two
passes. The first six paired rounds are pass one. The second pass
reverses engine order as well as variant order. Both passes use the
same three windows and the same compiled guest fixture files.
Read raw samples in each variant's results.json.
The revision field names the driver checkout. The interpreter_revision
field names the source archive. Object text measures the whole bridge
including the interpreter. Linked text also includes the Rust driver and
reference engine. A companion object with local labels must have identical
text to the measured object. The summary records individual handler text
sizes alongside static switch and division sites in optimized IR. These
include untaken paths. Dispatch counts exclude internal load transfers.

After all timed passes, separate instrumented copies replay a cold and
first reused call with ordinary output checks. Dispatch counts include
charge handlers and predicate retries. Subtract the pairs count from
current for observed savings. Cold preparation sums elapsed nanoseconds
from entry to publication of each lazily prepared block. Probe overhead,
clock resolution and scheduling affect these totals. Avoid subtracting
them from independent call timings. First reuse must publish no new
blocks. The probe never enters a measured link.

The replay identifies two-slot and three-slot handlers on initial entry
and at each chained handler lookup. Both unfused controls must have zero combined entries.
Each checked benchmark completes without faults, so
the current unfused control must make exactly one more outer call per two-slot
entry and two more per three-slot entry. The separate load count records
transfers inside indexed and scaled handlers. It includes one per scaled
entry and one per indexed pair. These internal transfers still execute
the original load handler. Replay older reports with the scripts at
their recorded revision.

Evaluate preparation cost, text growth and all three timing windows
on both architectures together. The comparison does not select families or
change the separate timing goal in #85.

## Sieve admission diagnostics

Run the manual **Inspect PVM admission** workflow on master for native x86-64.
For a local run on a clean default checkout, run `make bench-pvm` followed by
`XLLC=build/xllc python3 verification/pvm/admission.py` with the same compiler.
The diagnostic stages instrumented copies under `build/verification/pvm/admission/`.
It repeats the four Sieve workloads with the checked fixtures and engine
order from the ordinary run, retaining all 14 observations per process
in `phases.json`. Use the ordinary report for end-to-end comparisons.

Admission covers wire validation and prepared state initialization for
Ragnaröx, and module and instance creation for PolkaVM. Setup continues to
the interpreter entry point. Execution includes lazy block preparation.
The probe separately times the first offset-map clear inside Ragnaröx
execution and subtracts it from each execution sample before summarizing.
PolkaVM has no equivalent probe. Its internal allocation work stays in
the phase that performs it. Minor faults count process-wide events,
including code, data and probe activity. They do not measure bytes or
establish how much time was spent handling faults. The probes add overhead,
so compare first and fresh calls within each engine.

## Preparation and dispatch comparisons

Run **Compare PVM preparation and dispatch** manually on master. The
workflow `.github/workflows/pvm-lazy-map.yml` runs natively on x86-64
with `x86-64-v3` for both the bridge and Rust driver. Choose one
`experiment` input. Each row lists the extra defines on top of the
unfused build. All arms use directional dispatch and `-O3`. Only the
branch candidate changes eager branch linking.

| Experiment | Control | Candidate |
| --- | --- | --- |
| `map` (default input) | Default | `-Dpvm_lazy_map` |
| `branch` | Default | `-Dpvm_lazy_branch` |
| `gas` | Default | `-Dpvm_gas_push` |
| `direct-next` | Default | `-Dpvm_direct_next` |
| `post-rw` | `-Dpvm_fusion` | `-Dpvm_fusion_post_rw -Dpvm_fusion` |

Run `make setup` from a clean checkout, then run
`python3 verification/pvm/lazy_map.py` for the offset map comparison.
Add `--experiment branch` to compare eager and lazy branch linking.
Use `--experiment gas` to inline `@gas.push` at both decode sites with
the default map, linking and fusion settings. Use `--experiment direct-next`
to skip the published length check after successful debits, standalone
literals, unary operations and ordinary binary operations. Both arms
keep fusion off and use the same dispatch counter site in instrumented
builds. Use `--experiment post-rw`
to compare direct post-increment stores into resident writable data
with the original fused handler. Both builds use the same width-based
increments and fusion selection. Each comparison uses all
three timing windows for all 22 workloads, including `doom-init` and
`doom-tick`. Reports go to `build/verification/pvm/lazy-<experiment>/`.
The local command runs the driver tests. The workflow adds
`--check-interpreter` for the full PVM suite before sampling.

Earlier comparisons remain available through `lazy_map.summary(data)`.
Only options that change the current interpreter appear in the runner.
Use the measured revision for earlier benchmark schemas.

The control generates checked guest fixtures once. For each of the 22
workloads, it launches the two variants in adjacent independent processes
and alternates their order across six rounds. Each process uses the same
14 checked calls and three windows as the ordinary benchmark. Each ratio
divides the candidate median by the control median before rounding. The
geometric mean weights each workload equally, including sub-microsecond
calls where clock resolution can have a large effect.

The artifact includes `summary.md` and `results.json` with the process
order, raw clocks, fixture hashes, compiler arguments and executable
hashes. Replay it with `lazy_map.summary(data)` at the recorded revision.

## Dispatch placement

Run **Compare PVM dispatch placement** manually on master for native Linux
x86-64-v3. The `checked` and `checked64` modes also run on native Linux ARM64.
Each compares two builds. The other five modes compare four. All use `-O3` with fusion off.
The default `placement` mode compares the following arms.

| Arm | Change from default |
| --- | --- |
| `default` | Ordinary checked dispatch |
| `nop` | Replace the nine-byte length check and branch with one nine-byte NOP. Keep the indirect jump at its original address. |
| `early` | Move the same NOP just past the indirect tail jump. The jump moves nine bytes earlier. |
| `direct-next` | Compile normally with `-Dpvm_direct_next` at all 82 sites. |

Only the two placement controls change generated assembly under `build/`.
They cover 76 single-guard handlers. Both leave word division and full-width
division and remainder unchanged because those six handlers have multiple
exits. Word remainder has one guard and is included. Before sampling, the
driver checks the exact instruction sequences, unchanged handler entries
and all surrounding object and linked `.text` bytes against the default.
Addresses are linked virtual addresses before the ASLR slide.

Two four-round Williams squares balance launch positions and ordered
neighbours. Each of the 22 workloads runs in a fresh process for each
arm in each round. The six pairwise comparisons share the same 704
processes. Each window reports the ratio of medians and the number of
rounds in which the second arm took less time. Reuse takes the median
of calls 5 through 14 within each process first. Compare `nop` with
`early` to assess jump placement together with the cost of executing
the NOP. The normal direct build can also change layout elsewhere.

The artifact contains `results.json` with raw calls, order, linked
addresses and build identities, and `summary.md` with all three windows.
No privileged counters or instrumentation run during sampling.

### Checked jump alignment

Select `alignment` in the same workflow or run
`python3 verification/pvm/placement.py --mode alignment` after setup
on native Linux x86-64-v3. This mode retains the bounds check and both
handler loads at all 76 sites. It uses the same eight rounds, 22 workloads,
three windows and six pairwise comparisons.

| Arm | NOP bytes before the indirect jump | NOP bytes after the jump |
| --- | ---: | ---: |
| `default` | 0 | 0 |
| `padded` | 0 | 32 |
| `align16` | Minimum to reach a 16-byte boundary | Remainder of 32 |
| `align32` | Minimum to reach a 32-byte boundary | Remainder of 32 |

The driver links `padded` first and computes each split from the linked
jump address. Padding follows the second load and precedes the guard
target. The indirect jump skips the trailing NOPs. The guard skips the
loads, jump and all 32 bytes. All three padded builds must have identical
handler entries, guards, load addresses and surrounding object and linked
text. The driver checks the jump opcode at its final address before timing.

Compare with `padded` for the effect of shifting the jump and executing
the leading NOPs. Compare with `default` for the overall effect including
code growth. The `pvm-alignment` artifact records each site's addresses
and padding split in `results.json` and totals in `summary.md`. Replay
checks the target, build identities, layout and schedule in all seven modes.

### Direct handler packing

Select `packing` or run `python3 verification/pvm/placement.py --mode packing`
after setup on Linux x86-64-v3. Compare ordinary checked dispatch (`default`)
and production `direct-next` with two copies of the direct assembly under
`build/`. Both copies cover all 82 handlers, including the six division and
remainder handlers with multiple checked exits.

* `restored` adds the difference between the checked and direct spans from
  each handler entry to the next function symbol in the object. This restores
  the checked entry offsets even where the next function is outside the set.
* `plus16` adds 16 bytes after each handler, for 1,312 bytes per bridge.

Padding follows the final unconditional indirect jump and the function's
unwind directives, before alignment for the next function. No handler executes
the added NOPs. Before timing, the driver compares the object and linked bytes
and requires byte-identical handler instructions across the three direct
builds. It checks 16-byte entry alignment and cumulative shifts separately
for each bridge, allowing a constant link address shift per build.

The `pvm-packing` artifact records object offsets, linked virtual addresses
before ASLR, successor symbols, spans, instruction sizes and hashes, and
padding counts. Replay validates the layout and the same eight balanced
rounds over 22 workloads. The report includes all six paired comparisons
for each of the three timing windows.

### Direct handler slots

Select `slots` or run `python3 verification/pvm/placement.py --mode slots`
on the same host. The checked and compact direct builds stay unchanged.
For each of the 82 direct handlers, `slot32` and `slot64` round its
instruction size up to a multiple of 32 or 64 bytes respectively. A
70-byte body with an 80-byte span needs 16 extra bytes for a 96-byte
slot or 48 extra bytes for a 128-byte slot. The existing alignment gap
counts toward the slot.

Both variants use the packing experiment's unexecuted trailing NOPs and
retain the original 16-byte entry alignment. The driver adds no alignment directive
for the entry or jump. The same linked instruction checks,
eight rounds, 22 workloads and three windows apply. Replay checks each
span against the original direct body size in the `pvm-slots` artifact.

### Compiler entry alignment

Select `entry` or run `python3 verification/pvm/placement.py --mode entry`
on Linux x86-64-v3. The four unfused builds compare ordinary checked
dispatch and direct-next at the existing 16-byte alignment with direct-next
at 32 and 64 bytes. Each candidate uses a fresh copy of `pvm/` under
`build/`. Only the `align 16` declarations of the 82 callers of
`thread.ready` change. All four use ordinary xllc `--emit=obj` and Cargo
links. The compiler chooses the instruction layout and padding.

After linking, a separate compilation of expanded LLVM IR retains private
symbols for inspection. Its entire text section must match the measured
object. Two exported symbols locate the bridge in the final executable.
The driver checks every handler body against that link and records its
entry address before ASLR. Replay checks all 82 distinct aligned addresses
per bridge and build, the candidate source hashes and compiler arguments.
The `pvm-entry` artifact uses the same eight rounds, 22 workloads and three
windows as the other modes.

### Checked entry alignment

Compare ordinary checked dispatch at 16 bytes (`default`) with 32 bytes
(`checked32`) in mode `checked` or 64 bytes (`checked64`) in mode `checked64`.
Both builds in each pair keep the length check
and leave direct-next and fusion disabled. The candidate changes the same
82 source declarations in an isolated PVM copy. Both use the ordinary
object and Cargo path and the read-only linked entry checks described above.

Each of the 22 workloads runs eight fresh process pairs. The default runs
first in odd rounds and second in even rounds, for 352 processes per host.
Each window reports the candidate/default median ratio and paired wins.
The workflow saves separate `pvm-checked` or `pvm-checked64` artifacts for x86-64-v3 and ARM64.
ARM64 uses the native toolchains' default targets. To run on either Linux
host after setup, use `python3 verification/pvm/placement.py --mode checked`
or `python3 verification/pvm/placement.py --mode checked64`.
