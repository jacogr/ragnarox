<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# PVM interpreter performance

On `master`, run `make bench-pvm` with Python 3.9+, stable Rust and the
normal project toolchain on Linux or macOS. The [workflow](../../.github/workflows/bench-pvm.yml)
runs on pushes to master on native Linux x86-64 and ARM64. Each job publishes
`summary.md` and `results.json` from `build/verification/pvm/performance/`.
The JSON retains every CPU and elapsed observation in nanoseconds, engine
order, toolchain, revision and input hashes. Incorrect output or missing
samples fail the run. Timings have no pass threshold.

## How to read the comparison

Each engine gets its own process with all eleven cases in fixture order.
Six rounds alternate which interpreter starts first. Each case measures
one cold call including admission, two more warmups and ten reused calls.
The table reports median elapsed time across processes, taking the median
of the ten reused samples in each process first. Divide the Ragnaröx time
by the Parity time. A value of 2× means Ragnaröx took twice as long.
Compare within one job. Scheduling, clock resolution and runner hardware
can distort small differences, particularly for sub-microsecond calls.

Both engines run the same code, initial registers, gas and memory. We build
xllc at `-O2` and the locked Rust reference in release mode. Parity uses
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
an immutable source snapshot, whereas Ragnaröx and Parity repopulate guest
memory. The sparse rows therefore include different restoration strategies.

| Case | Cold RX | Cold Parity | Cold Ragnarok | Reused RX | Reused Parity | Reused Ragnarok | RX/Parity | RX/Ragnarok |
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
